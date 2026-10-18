"""Bounded Python abstract interpretation. Source is data; never import or execute it."""
import ast
import hashlib
import sys
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path

VERSION=1
MAX_FUNCTIONS,MAX_NODES,MAX_OPERATIONS,MAX_CALL_DEPTH,MAX_STEPS=300,60_000,75_000,5,32
SECONDS=3
_LOADED_DATAFLOW_HASH=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
BUILTINS={"input","eval","exec","str","bytes","list","tuple","dict","set","int","float","bool","len","range","enumerate","zip"}


@dataclass(frozen=True)
class Step:
    path:str
    line:int
    kind:str
    label:str


@dataclass(frozen=True)
class Value:
    paths:tuple=()
    ref:str|None=None
    uncertain:bool=False
    alternatives:tuple=()


EMPTY=Value()


class Budget(Exception):pass


def qualified(node):
    if isinstance(node,ast.Name):return node.id
    if isinstance(node,ast.Attribute):return qualified(node.value)+"."+node.attr
    return ""


class Flow:
    def __init__(self,trees):
        self.trees=trees;self.functions={};self.bindings={};self.issues={};self.operations=0;self.nodes=0
        self.started=time.monotonic();self.notes={};self.exhausted=[];self.analyzed=set();self.defaults={}
        self.modules={p:p[:-3].replace("/",".").removesuffix(".__init__") for p in trees}

    def tick(self):
        self.operations+=1
        if self.operations>MAX_OPERATIONS or time.monotonic()-self.started>SECONDS:raise Budget("Operation/time budget exceeded")

    def note(self,path,message):
        self.notes.setdefault((path,message),0);self.notes[(path,message)]+=1

    def append(self,value,path,node,kind,label):
        step=Step(path,getattr(node,"lineno",1),kind,label[:160]);paths=[]
        for trace in value.paths:
            if step in trace:paths.append(trace);continue
            if len(trace)>=MAX_STEPS:raise Budget("Trace-length budget exceeded")
            paths.append(trace+(step,))
        return replace(value,paths=tuple(paths))

    def merge(self,*values):
        paths=[]
        for value in values:
            for trace in value.paths:
                if trace not in paths:paths.append(trace)
        paths.sort(key=lambda p:(len(p),p[0].path,p[0].line))
        if len(paths)>3:
            self.note("*","Additional source paths omitted from a merged value")
            if "Source-path budget exceeded" not in self.exhausted:self.exhausted.append("Source-path budget exceeded")
        refs={v.ref for v in values}
        targets=sorted({r for v in values for r in ((v.ref,) if v.ref else v.alternatives)})
        if len(targets)>3:
            if "Callable-target budget exceeded" not in self.exhausted:self.exhausted.append("Callable-target budget exceeded")
        return Value(tuple(paths[:3]),next(iter(refs)) if len(refs)==1 and not any(v.alternatives for v in values) else None,
                     any(v.uncertain for v in values) or len(refs)>1,tuple(targets[:3]) if len(refs)>1 or any(v.alternatives for v in values) else ())

    def join(self,*environments):
        return {k:self.merge(*(e.get(k,EMPTY) for e in environments)) for k in set().union(*(e.keys() for e in environments))}

    def import_bindings(self,path,node,env):
        if isinstance(node,ast.Import):
            for alias in node.names:env[alias.asname or alias.name.split(".")[0]]=Value(ref=alias.name if alias.asname else alias.name.split(".")[0])
        else:
            if node.level:
                package=self.modules[path] if path.endswith("/__init__.py") else self.modules[path].rpartition(".")[0]
                parts=package.split(".") if package else []
                base=".".join(parts[:max(0,len(parts)-node.level+1)]+([node.module] if node.module else []))
            else:base=node.module or ""
            for alias in node.names:
                if alias.name=="*":self.note(path,"Wildcard import is not resolved");continue
                env[alias.asname or alias.name]=Value(ref=".".join(filter(None,[base,alias.name])))

    def index(self):
        for path,tree in self.trees.items():
            for node in ast.walk(tree):
                self.tick();self.nodes+=1
                if self.nodes>MAX_NODES:raise Budget("AST/index node budget exceeded")
                if isinstance(node,(ast.ClassDef,ast.Lambda,ast.Global,ast.Nonlocal,ast.Yield,ast.YieldFrom,ast.Match,ast.TryStar)):
                    self.note(path,"Classes, closures, generators, pattern/exception dispatch and globals are not fully modeled")
            env={name:Value(ref=name) for name in BUILTINS}
            for node in tree.body:
                if isinstance(node,(ast.Import,ast.ImportFrom)):self.import_bindings(path,node,env)
                if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                    if len(self.functions)>=MAX_FUNCTIONS:raise Budget("Function budget exceeded")
                    key=self.modules[path]+"."+node.name
                    if key in self.functions:self.note(path,"Function redefinition may change runtime dispatch")
                    self.functions[key]=(path,node)
                    env[node.name]=Value(ref=key)
            self.bindings[path]=env

    def source(self,path,node,label,assumed=False):
        return Value(((Step(path,getattr(node,"lineno",1),"source",label[:160]),),),uncertain=assumed)

    def request_source(self,ref,call=False):
        prefix=next((p for p in ["flask.request","request"] if ref==p or ref.startswith(p+".")),None)
        if not prefix:return False
        tail=ref[len(prefix):].lstrip(".").split(".")
        fields={"args","form","values","json","data","GET","POST","body","query_params","path_params","headers","cookies","files"}
        if call:return tail==["get_json"] or len(tail)==2 and tail[0] in fields and tail[1] in {"get","getlist","__getitem__","items","values","keys"}
        return len(tail)==1 and tail[0] in fields

    def bind(self,node,value,env,path):
        if isinstance(node,ast.Name):env[node.id]=self.append(value,path,node,"assignment","Bind "+node.id)
        elif isinstance(node,(ast.Tuple,ast.List)):
            for target in node.elts:self.bind(target,value,env,path)
        elif isinstance(node,ast.Attribute):
            env[qualified(node)]=self.append(value,path,node,"assignment","Write "+qualified(node))
            self.note(path,"Heap aliases and attribute side effects are only approximated")
        else:self.note(path,"Dynamic/container assignment is not fully modeled")

    def sink(self,path,node,rule,title,value,assumption):
        if not value.paths:return
        terminal=self.append(value,path,node,"sink",title)
        key=(path,node.lineno,rule)
        prior=self.issues.get(key)
        if prior is None and len(self.issues)>=200:raise Budget("Traced-sink record budget exceeded")
        merged=self.merge(Value(tuple(prior["paths"]),uncertain=prior["uncertain"]) if prior else EMPTY,terminal)
        self.issues[key]={"path":path,"line":node.lineno,"rule":rule,"title":title,"paths":merged.paths,
                          "uncertain":merged.uncertain,"assumption":assumption}

    def expression(self,node,env,path,stack,depth=0):
        self.tick()
        if node is None:return EMPTY
        if depth>80:raise Budget("Expression-depth budget exceeded")
        sub=lambda n:self.expression(n,env,path,stack,depth+1)
        if isinstance(node,ast.Constant):return EMPTY
        if isinstance(node,ast.Name):
            return env.get(node.id,Value(ref=node.id) if node.id in BUILTINS else Value(uncertain=True))
        if isinstance(node,ast.NamedExpr):
            value=sub(node.value);self.bind(node.target,value,env,path);return value
        if isinstance(node,ast.Attribute):
            if qualified(node) in env:return env[qualified(node)]
            base=sub(node.value)
            if base.alternatives:
                values=[]
                for target in base.alternatives:
                    ref=target+"."+node.attr
                    values.append(replace(self.source(path,node,"Assumed request interface: "+ref,True),ref=ref) if self.request_source(ref) else replace(base,ref=ref,alternatives=(),uncertain=True))
                return self.merge(*values)
            ref=(base.ref+"."+node.attr) if base.ref else ""
            if self.request_source(ref):return replace(self.source(path,node,("Assumed request parameter: " if ref.startswith("request.") else "Request data: ")+ref,ref.startswith("request.")),ref=ref)
            if ref=="sys.argv":return self.source(path,node,"Command-line arguments")
            return replace(base,ref=ref or None)
        if isinstance(node,ast.Call):return self.call(node,env,path,stack,depth)
        if isinstance(node,ast.Subscript) and isinstance(node.value,(ast.List,ast.Tuple)) and isinstance(node.slice,ast.Constant) and type(node.slice.value) is int:
            values=[sub(value) for value in node.value.elts]
            index=node.slice.value
            if -len(values)<=index<len(values):return values[index]
            return EMPTY
        if isinstance(node,ast.IfExp):
            sub(node.test)
            if isinstance(node.test,ast.Constant):return sub(node.body if bool(node.test.value) else node.orelse)
            return self.merge(sub(node.body),sub(node.orelse))
        if isinstance(node,ast.BoolOp):
            values=[]
            for child in node.values:
                values.append(sub(child))
                if isinstance(child,ast.Constant) and (isinstance(node.op,ast.And) and not bool(child.value) or isinstance(node.op,ast.Or) and bool(child.value)):break
            return self.merge(*values)
        if isinstance(node,(ast.Lambda,ast.ListComp,ast.SetComp,ast.DictComp,ast.GeneratorExp)):
            self.note(path,"Closure/comprehension flow is not fully modeled")
        values=[sub(child) for child in ast.iter_child_nodes(node) if isinstance(child,ast.expr)]
        value=self.merge(*values) if values else EMPTY
        if not isinstance(node,ast.Await):value=replace(value,ref=None,alternatives=())
        return self.append(value,path,node,"transform",type(node).__name__)

    def call(self,node,env,path,stack,depth):
        callee=self.expression(node.func,env,path,stack,depth+1);name=callee.ref or ""
        if callee.alternatives:
            outcomes=[]
            for target in callee.alternatives:
                name_node=ast.copy_location(ast.Name(id="__rivet_flow_target",ctx=ast.Load()),node.func)
                modeled=ast.copy_location(ast.Call(func=name_node,args=node.args,keywords=node.keywords),node)
                outcomes.append(self.call(modeled,{**env,"__rivet_flow_target":Value(callee.paths,ref=target,uncertain=True)},path,stack,depth+1))
            self.note(path,"Branch callable alternatives are conservatively joined")
            return self.merge(*outcomes)
        args=[];expanded=[];keywords={}
        for argument in node.args:
            if isinstance(argument,ast.Starred):
                if isinstance(argument.value,(ast.List,ast.Tuple)):
                    args.extend(self.expression(a,env,path,stack,depth+1) for a in argument.value.elts)
                else:expanded.append(replace(self.expression(argument.value,env,path,stack,depth+1),uncertain=True))
            else:args.append(self.expression(argument,env,path,stack,depth+1))
        for keyword in node.keywords:
            if keyword.arg is None and isinstance(keyword.value,ast.Dict) and all(isinstance(k,ast.Constant) and isinstance(k.value,str) for k in keyword.value.keys):
                for key,value in zip(keyword.value.keys,keyword.value.values):keywords[key.value]=self.expression(value,env,path,stack,depth+1)
            else:keywords[keyword.arg]=self.expression(keyword.value,env,path,stack,depth+1)
        if callee.uncertain:
            args=[replace(value,uncertain=True) for value in args]
            keywords={k:replace(value,uncertain=True) for k,value in keywords.items()}
        if name in self.functions:
            target_path,function=self.functions[name]
            if name in stack or len(stack)>=MAX_CALL_DEPTH:
                self.note(path,"Recursive/call-depth boundary approximated")
                if "Call-depth/recursion budget exceeded" not in self.exhausted:self.exhausted.append("Call-depth/recursion budget exceeded")
                return replace(self.merge(*args,*keywords.values()),ref=None,uncertain=True)
            parameters=function.args.posonlyargs+function.args.args
            bound={}
            for parameter,value in zip(parameters,args):bound[parameter.arg]=self.append(value,path,node,"argument","Pass "+parameter.arg+" to "+function.name)
            for key,value in keywords.items():
                if key is None:self.note(path,"Expanded keyword arguments are approximated");continue
                bound[key]=self.append(value,path,node,"argument","Pass "+key+" to "+function.name)
            if expanded or None in keywords:
                self.note(path,"Dynamic expanded call arguments are conservatively joined")
                spread=replace(self.merge(*expanded,keywords.get(None,EMPTY)),uncertain=True)
                for parameter in parameters+function.args.kwonlyargs:
                    if parameter.arg not in bound:bound[parameter.arg]=self.append(spread,path,node,"argument","Expanded argument to "+parameter.arg)
            if function.args.vararg:bound[function.args.vararg.arg]=self.merge(*args[len(parameters):],*expanded)
            if function.args.kwarg:
                declared={p.arg for p in parameters+function.args.kwonlyargs}
                bound[function.args.kwarg.arg]=self.merge(*(v for k,v in keywords.items() if k not in declared))
            returned=self.invoke(name,bound,stack)
            return self.append(returned,path,node,"call-return","Result from "+function.name)
        first=args[0] if args else next((keywords[k] for k in ["args","command","query","sql","source","stream","data"] if k in keywords),self.merge(*expanded,keywords.get(None,EMPTY)))
        first=replace(first,uncertain=first.uncertain or callee.uncertain)
        if name in {"input","builtins.input"}:return self.source(path,node,"Interactive input()",callee.uncertain)
        if self.request_source(name,call=True):
            if callee.paths:return self.append(replace(callee,ref=None,alternatives=()),path,node,"source-read","Read request data through "+name)
            return self.source(path,node,("Assumed request parameter: " if name.startswith("request.") else "Request data: ")+name,name.startswith("request."))
        if name in {"eval","exec","builtins.eval","builtins.exec"}:
            self.sink(path,node,"security.dynamic-execution","Untrusted input reaches dynamic execution",first,"Built-in eval/exec argument")
        raw=qualified(node.func)
        if (name or raw).endswith((".execute",".executemany")):
            self.sink(path,node,"security.sql-interpolation","Untrusted input reaches a SQL query",first,"An execute-like receiver is modeled as a SQL sink; receiver type is not proven")
        shell=any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in node.keywords)
        if name in {"os.system","os.popen"} or name.startswith("subprocess.") and name.rsplit(".",1)[-1] in {"run","Popen","call","check_call","check_output"} and shell:
            self.sink(path,node,"security.shell-injection","Untrusted input reaches shell execution",first,"Explicit shell=True or os.system/popen")
        safe_loader="yaml" not in self.modules.values() and any(k.arg=="Loader" and self.expression(k.value,env,path,stack,depth+1).ref in {"yaml.SafeLoader","yaml.CSafeLoader"} for k in node.keywords)
        if name in {"yaml.unsafe_load","yaml.load"} and not (name=="yaml.load" and safe_loader):
            self.sink(path,node,"security.unsafe-yaml","Untrusted input reaches an unsafe YAML loader",first,"Only explicitly resolved SafeLoader/CSafeLoader is exempt")
        if name in {"pickle.loads","pickle.load","_pickle.loads","_pickle.load"}:
            self.sink(path,node,"security.unsafe-deserialization","Untrusted input reaches pickle deserialization",first,"Pickle input can instantiate executable Python objects")
        if name in {"flask.render_template_string","jinja2.Template"}:
            self.sink(path,node,"security.template-injection","Untrusted input becomes a template program",first,"Known template-compilation API; no claim that HTML escaping prevents template evaluation")
        joined=self.merge(callee,*args,*expanded,*keywords.values())
        if joined.paths:
            self.note(path,"Unknown library/call return conservatively carries taint")
            joined=replace(joined,ref=None,alternatives=(),uncertain=True)
            return self.append(joined,path,node,"unknown-call","Unresolved call: "+(name or raw or "dynamic"))
        return EMPTY

    def invoke(self,key,bound,stack):
        self.tick();path,function=self.functions[key];self.analyzed.add(key)
        env=dict(self.bindings[path])
        pending=list(function.body);locals_found=set();global_names=set()
        while pending:
            node=pending.pop();self.tick()
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef)):
                locals_found.add(node.name);continue
            if isinstance(node,(ast.Global,ast.Nonlocal)):global_names.update(node.names)
            if isinstance(node,ast.Name) and isinstance(node.ctx,ast.Store):locals_found.add(node.id)
            if isinstance(node,(ast.Import,ast.ImportFrom)):
                locals_found.update(a.asname or a.name.split(".")[0] for a in node.names if a.name!="*")
            pending.extend(ast.iter_child_nodes(node))
        for name in locals_found-global_names:env[name]=EMPTY
        all_parameters=function.args.posonlyargs+function.args.args+function.args.kwonlyargs
        for parameter in all_parameters:env[parameter.arg]=bound.get(parameter.arg,self.defaults.get(key,{}).get(parameter.arg,Value(ref="request") if parameter.arg=="request" else EMPTY))
        for parameter in [function.args.vararg,function.args.kwarg]:
            if parameter:env[parameter.arg]=bound.get(parameter.arg,EMPTY);self.note(path,"Variadic container element flow is joined")
        _,returned,_=self.block(function.body,env,path,stack+(key,))
        return self.merge(*returned) if returned else EMPTY

    def block(self,body,env,path,stack,depth=0):
        if depth>80:raise Budget("Statement-depth budget exceeded")
        returned=[]
        for node in body:
            self.tick();expr=lambda n:self.expression(n,env,path,stack)
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                if stack:self.note(path,"Nested function/closure body is not resolved")
                parameters=node.args.posonlyargs+node.args.args
                defaults={p.arg:expr(v) for p,v in zip(parameters[len(parameters)-len(node.args.defaults):],node.args.defaults)}
                defaults.update({p.arg:expr(v) for p,v in zip(node.args.kwonlyargs,node.args.kw_defaults) if v is not None})
                self.defaults[self.modules[path]+"."+node.name]=defaults
                for decorator in node.decorator_list:expr(decorator)
                continue
            if isinstance(node,ast.ClassDef):continue
            if isinstance(node,(ast.Import,ast.ImportFrom)):self.import_bindings(path,node,env)
            elif isinstance(node,(ast.Assign,ast.AnnAssign,ast.AugAssign)):
                value=expr(node.value)
                if isinstance(node,ast.AugAssign):value=self.merge(expr(node.target),value)
                for target in node.targets if isinstance(node,ast.Assign) else [node.target]:self.bind(target,value,env,path)
            elif isinstance(node,ast.Return):
                returned.append(self.append(expr(node.value),path,node,"return","Return from "+stack[-1].rsplit(".",1)[-1] if stack else "Return"));return env,returned,False
            elif isinstance(node,ast.If):
                expr(node.test)
                branches=[node.body,node.orelse]
                if isinstance(node.test,ast.Constant) and type(node.test.value) is bool:branches=[node.body if node.test.value else node.orelse]
                outcomes=[self.block(branch,dict(env),path,stack,depth+1) for branch in branches]
                returned.extend(v for _,values,_ in outcomes for v in values)
                alive=[e for e,_,alive in outcomes if alive]
                if not alive:return env,returned,False
                env=self.join(*alive)
            elif isinstance(node,(ast.For,ast.AsyncFor,ast.While)):
                initial=dict(env);state=dict(env)
                for iteration in range(3):
                    before=state
                    loop_env=dict(state)
                    if isinstance(node,ast.While):self.expression(node.test,loop_env,path,stack)
                    else:self.bind(node.target,self.expression(node.iter,loop_env,path,stack),loop_env,path)
                    after,values,_=self.block(node.body,loop_env,path,stack,depth+1);returned.extend(values)
                    state=self.join(initial,after)
                    if state==before:break
                else:
                    self.note(path,"Loop fixed point exceeded three iterations")
                    if "Loop fixed-point budget exceeded" not in self.exhausted:self.exhausted.append("Loop fixed-point budget exceeded")
                env,values,_=self.block(node.orelse,state,path,stack,depth+1);returned.extend(values)
            elif isinstance(node,(ast.With,ast.AsyncWith)):
                for item in node.items:
                    value=expr(item.context_expr)
                    if item.optional_vars:self.bind(item.optional_vars,value,env,path)
                env,values,alive=self.block(node.body,env,path,stack,depth+1);returned.extend(values)
                if not alive:return env,returned,False
            elif isinstance(node,ast.Try):
                self.note(path,"Exception paths/finally return behavior are approximated")
                outcomes=[self.block(branch,dict(env),path,stack,depth+1) for branch in [node.body]+[h.body for h in node.handlers]]
                env=self.join(*(e for e,_,_ in outcomes));returned.extend(v for _,values,_ in outcomes for v in values)
                env,values,_=self.block(node.orelse+node.finalbody,env,path,stack,depth+1);returned.extend(values)
            elif isinstance(node,(ast.Break,ast.Continue,ast.Raise)):
                if isinstance(node,ast.Raise):expr(node.exc)
                return env,returned,False
            elif isinstance(node,ast.Delete):
                for target in node.targets:
                    if isinstance(target,ast.Name):env[target.id]=EMPTY
            else:
                for child in ast.iter_child_nodes(node):
                    if isinstance(child,ast.expr):expr(child)
        return env,returned,True

    def run(self):
        try:
            self.index()
            for path,tree in self.trees.items():
                env,_,_=self.block(tree.body,dict(self.bindings[path]),path,())
                self.bindings[path]=env
            for key in self.functions:self.invoke(key,{},())
        except (Budget,RecursionError) as exc:self.exhausted.append(str(exc) if isinstance(exc,Budget) else "Python interpretation recursion limit")
        results=[]
        for record in self.issues.values():
            paths=record.pop("paths")
            record["dataflow"]={"kind":"bounded-python-taint","version":VERSION,"traces":[[asdict(step) for step in trace] for trace in paths],
                "uncertain":record["uncertain"],"assumption":record.pop("assumption"),
                "caveat":"Static modeled path, not proof of exploitability, runtime reachability or complete coverage."}
            results.append(record)
        return results,{"status":"incomplete" if self.exhausted else "bounded","budgetExceeded":bool(self.exhausted),"reasons":self.exhausted,
            "functionsIndexed":len(self.functions),"functionsAnalyzed":len(self.analyzed),"operations":self.operations,"nodes":self.nodes,
            "durationMs":round((time.monotonic()-self.started)*1000),"traces":len(results),
            "limits":{"functions":MAX_FUNCTIONS,"nodes":MAX_NODES,"operations":MAX_OPERATIONS,"callDepth":MAX_CALL_DEPTH,"traceSteps":MAX_STEPS,"sourcePaths":3,"sinkRecords":200,"seconds":SECONDS},
            "limitations":[{"path":p,"message":m,"count":n} for (p,m),n in list(self.notes.items())[:40]],
            "scope":"Explicit modeled Python sources/sinks and direct helper calls. Unknown paths are not proof of safety."}


def analyze(trees):return Flow(trees).run()


def policy_hash():
    from .inspection import digest,_LOADED_INSPECTION_HASH
    if digest(Path(__file__).read_bytes())!=_LOADED_DATAFLOW_HASH or digest(Path(__file__).with_name("inspection.py").read_bytes())!=_LOADED_INSPECTION_HASH:
        raise ValueError("Analysis code changed on disk; restart Rivet before verification or analysis")
    from .jsflow import fingerprint
    return digest(_LOADED_DATAFLOW_HASH+_LOADED_INSPECTION_HASH+fingerprint()+sys.version.split()[0])


def require_current(receipt):
    if receipt.get("analysisPolicyHash")!=policy_hash():
        raise ValueError("Analysis engine changed; verify again under the current models")


def in_scope(finding,selected):
    return finding["path"] in selected or any(step["path"] in selected for trace in finding.get("dataflow",{}).get("traces",[]) for step in trace)
