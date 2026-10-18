"""Native JS/TS abstract interpretation in a fixed worker; never execute source."""
import importlib
import json
import posixpath
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import asdict, replace
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

if __package__ in {None,""}:sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from rivet.dataflow import Flow, Value, EMPTY, Budget
from rivet.inspection import digest

WORKER=Path(__file__).resolve()
LOADED_HASH=digest(WORKER.read_bytes())
CACHE=OrderedDict()
LOCK=threading.Lock()
FUNCTION_TYPES={"function_declaration","function_expression","arrow_function"}
BUILTINS={"eval","Function","window","globalThis","document","location","process","prompt","require","URLSearchParams"}


def field(node,name):return node.child_by_field_name(name) if node else None


def at(node):return node if hasattr(node,"lineno") else SimpleNamespace(lineno=node.start_point.row+1)


class JavaScriptFlow(Flow):
    def __init__(self,trees,files):
        super().__init__(trees)
        self.raw={p:s.encode() for p,s in files.items()};self.exports={p:{} for p in trees}

    def text(self,path,node):return self.raw[path][node.start_byte:node.end_byte].decode() if node else ""

    def key(self,path,node):return "fn:"+path+":"+str(node.start_byte)

    def append(self,value,path,node,kind,label):return super().append(value,path,at(node),kind,label)

    def source(self,path,node,label,assumed=False):return super().source(path,at(node),label,assumed)

    def sink(self,path,node,rule,title,value,assumption):return super().sink(path,at(node),rule,title,value,assumption)

    def walk(self,node):
        stack=[node]
        while stack:
            current=stack.pop();self.tick();yield current;stack.extend(reversed(current.named_children))

    def literal(self,path,node):
        if node and node.type=="string":
            value=self.text(path,node)
            if "\\" not in value:return value[1:-1]
        return None

    def truth(self,path,node):
        while node and node.type=="parenthesized_expression" and node.named_children:node=node.named_children[0]
        if not node:return None
        if node.type in {"false","null","undefined"}:return False
        if node.type in {"true","object","array"}|FUNCTION_TYPES:return True
        if node.type=="string":
            literal=self.literal(path,node)
            return bool(literal) if literal is not None else None
        if node.type=="number":
            text=self.text(path,node).removesuffix("n").replace("_","")
            try:return bool(int(text,0) if text.lower().startswith(("0x","0o","0b")) else float(text))
            except ValueError:return None
        return None

    def target(self,path,module):
        if not module.startswith("."):return "external:"+module.removeprefix("node:")
        base=posixpath.normpath(posixpath.join(posixpath.dirname(path),module))
        if base.startswith("../") or base.startswith("/"):return None
        choices=[base]+[base+suffix for suffix in [".js",".mjs",".cjs",".jsx",".ts",".tsx","/index.js","/index.ts","/index.tsx"]]
        for candidate in choices:
            if candidate in self.trees:return "module:"+candidate
        self.note(path,"Local module resolution is incomplete; package/build/export maps are not executed")
        return None

    def resolved(self,value,seen=()):
        ref=value.ref or ""
        if not ref.startswith("export:"):return value
        if ref in seen or len(seen)>=5:
            self.exhausted.append("Export resolution depth/cycle budget exceeded");return Value(value.paths,uncertain=True)
        path,name=ref[7:].rsplit("#",1)
        result=self.exports.get(path,{}).get(name,EMPTY)
        return self.resolved(self.merge(value,result) if value.paths else result,seen+(ref,))

    def property(self,value,name,path,node):
        value=self.resolved(value);ref=value.ref or ""
        if value.alternatives:return self.merge(*(self.property(Value(value.paths,ref=r,uncertain=True),name,path,node) for r in value.alternatives))
        if ref.startswith("module:"):return Value(ref="export:"+ref[7:]+"#"+name)
        if ref.startswith("external:"):return replace(value,ref=ref+"."+name)
        if ref.startswith("commonjs-module:") and name=="exports":return Value(ref="module:"+ref[16:])
        if ref in {"window","globalThis"} and name in BUILTINS:return Value(ref=name)
        if ref=="request" and name in {"query","body","params","headers","cookies","url"}:
            return self.source(path,node,"Assumed request interface: request."+name,True)
        if ref in {"location","window.location","globalThis.location","document.location"} and name in {"search","hash","href"}:
            return self.source(path,node,"Browser location input: "+ref+"."+name)
        if ref=="process" and name=="argv":return self.source(path,node,"Node process arguments")
        return replace(value,ref=ref+"."+name if ref else None)

    def names(self,path,node):
        if not node:return []
        if node.type in {"identifier","shorthand_property_identifier_pattern"}:return [self.text(path,node)]
        if node.type in {"required_parameter","optional_parameter"}:return self.names(path,field(node,"pattern"))
        if node.type in {"assignment_pattern","object_assignment_pattern"}:return self.names(path,field(node,"left"))
        if node.type=="pair_pattern":return self.names(path,field(node,"value"))
        return [name for child in node.named_children for name in self.names(path,child) if child.type not in {"type_annotation","predefined_type","property_identifier"}]

    def bind(self,node,value,env,path,stack=()):
        if not node:return
        kind=node.type
        if kind in {"identifier","shorthand_property_identifier_pattern"}:
            env[self.text(path,node)]=self.append(value,path,node,"assignment","Bind "+self.text(path,node));return
        if kind in {"required_parameter","optional_parameter"}:return self.bind(field(node,"pattern"),value,env,path,stack)
        if kind in {"assignment_pattern","object_assignment_pattern"}:
            self.note(path,"Destructuring default/undefined behavior is approximated")
            return self.bind(field(node,"left"),self.merge(value,self.expression(field(node,"right"),env,path,stack)),env,path,stack)
        if kind=="object_pattern":
            for item in node.named_children:
                if item.type=="pair_pattern":name=self.text(path,field(item,"key"));target=field(item,"value")
                else:name=self.text(path,item);target=item
                self.bind(target,self.property(value,name,path,item),env,path,stack)
            return
        if kind in {"array_pattern","rest_pattern"}:
            self.note(path,"Destructuring/rest containers conservatively join element flow")
            for child in node.named_children:self.bind(child,replace(value,ref=None,alternatives=()),env,path,stack)
            return
        if kind in {"member_expression","subscript_expression"}:
            name=self.member_name(path,node);base=self.expression(field(node,"object"),env,path,stack)
            if name in {"innerHTML","outerHTML"}:
                self.sink(path,node,"security.dom-html","Untrusted input reaches raw HTML assignment",value,"An HTML-named receiver property is modeled as a DOM sink; receiver type is not proven")
            if (base.ref or "").startswith("commonjs-module:") and name=="exports":self.exports[path]["default"]=value
            elif base.ref=="module:"+path:self.exports[path][name]=value
            env[self.text(path,node)]=self.append(value,path,node,"assignment","Write property "+name[:100])
            self.note(path,"Heap aliases, setters and object field effects are only approximated");return
        self.note(path,"Unsupported assignment pattern")

    def member_name(self,path,node):
        if node.type=="member_expression":return self.text(path,field(node,"property"))
        return self.literal(path,field(node,"index")) or "?"

    def display_name(self,path,node):
        if not node:return "dynamic"
        if node.type=="identifier":return self.text(path,node)
        if node.type=="member_expression":return self.display_name(path,field(node,"object"))+"."+self.text(path,field(node,"property"))
        if node.type=="subscript_expression":return self.display_name(path,field(node,"object"))+".[computed]"
        return "dynamic"

    def imports(self,path,node,env):
        if self.text(path,node).lstrip().startswith("import type "):
            self.note(path,"Type-only imports do not establish runtime bindings");return
        module=self.literal(path,field(node,"source"))
        if module is None:self.note(path,"Escaped/dynamic module specifier is not resolved");return
        target=self.target(path,module)
        if not target:return
        clause=next((n for n in node.named_children if n.type=="import_clause"),None)
        if not clause:return
        def imported(name):return Value(ref="export:"+target[7:]+"#"+name) if target.startswith("module:") else Value(ref=target+("."+name if name!="default" else ""))
        for child in clause.named_children:
            if child.type=="identifier":env[self.text(path,child)]=imported("default")
            elif child.type=="namespace_import":env[self.text(path,child.named_children[-1])]=Value(ref=target)
            elif child.type=="named_imports":
                for item in child.named_children:
                    if self.text(path,item).lstrip().startswith("type "):continue
                    name=self.text(path,field(item,"name"));alias=self.text(path,field(item,"alias")) or name
                    env[alias]=imported(name)

    def update_exports(self,path,node,env):
        declaration=field(node,"declaration");value=field(node,"value");module=self.literal(path,field(node,"source"))
        if value:self.exports[path]["default"]=self.expression(value,env,path,())
        if declaration:
            if declaration.type=="function_declaration":
                name=self.text(path,field(declaration,"name"));self.exports[path][name]=Value(ref=self.key(path,declaration))
                if self.text(path,node).startswith("export default"):self.exports[path]["default"]=Value(ref=self.key(path,declaration))
            elif declaration.type in {"lexical_declaration","variable_declaration"}:
                for child in declaration.named_children:
                    for name in self.names(path,field(child,"name")):self.exports[path][name]=env.get(name,EMPTY)
        clause=next((n for n in node.named_children if n.type=="export_clause"),None)
        if clause:
            target=self.target(path,module) if module else None
            for item in clause.named_children:
                name=self.text(path,field(item,"name"));alias=self.text(path,field(item,"alias")) or name
                self.exports[path][alias]=Value(ref="export:"+target[7:]+"#"+name) if target and target.startswith("module:") else env.get(name,EMPTY)
        elif module:self.note(path,"Wildcard/re-export module namespace is not fully resolved")

    def index(self):
        for path,tree in self.trees.items():
            env={name:Value(ref=name) for name in BUILTINS};env.update(module=Value(ref="commonjs-module:"+path),exports=Value(ref="module:"+path))
            for node in self.walk(tree.root_node):
                self.nodes+=1
                if self.nodes>60_000:raise Budget("JS/TS AST/index node budget exceeded")
                if node.type in FUNCTION_TYPES:
                    if len(self.functions)>=300:raise Budget("JS/TS function budget exceeded")
                    self.functions[self.key(path,node)]=(path,node)
                if node.type in {"class_declaration","class","method_definition","generator_function","generator_function_declaration","yield_expression","switch_statement","try_statement","with_statement"}:
                    self.note(path,"Classes/closures/generators, exceptions, switch and runtime dispatch are not fully modeled")
            self.bindings[path]=env
            for node in tree.root_node.named_children:
                declaration=field(node,"declaration") if node.type=="export_statement" else node
                if declaration and declaration.type=="function_declaration":env[self.text(path,field(declaration,"name"))]=Value(ref=self.key(path,declaration))
                if node.type=="export_statement":self.update_exports(path,node,env)
        for path,tree in self.trees.items():
            for node in tree.root_node.named_children:
                if node.type=="import_statement":self.imports(path,node,self.bindings[path])

    def expression(self,node,env,path,stack,depth=0):
        self.tick()
        if not node:return EMPTY
        if depth>80:raise Budget("JS/TS expression-depth budget exceeded")
        kind=node.type;sub=lambda n:self.expression(n,env,path,stack,depth+1)
        if kind in {"identifier","shorthand_property_identifier"}:return self.resolved(env.get(self.text(path,node),EMPTY))
        if kind in {"string","number","true","false","null","undefined","regex","string_fragment","type_annotation","predefined_type","type_identifier"}:return EMPTY
        if kind in FUNCTION_TYPES:return Value(ref=self.key(path,node))
        if kind in {"parenthesized_expression","await_expression","as_expression","satisfies_expression","non_null_expression","type_assertion"}:
            children=[n for n in node.named_children if n.type not in {"type_arguments","type_annotation","predefined_type","type_identifier"}]
            return sub(children[-1] if kind=="type_assertion" else children[0]) if children else EMPTY
        if kind in {"member_expression","subscript_expression"}:
            if self.text(path,node) in env:return self.resolved(env[self.text(path,node)])
            return self.resolved(self.property(sub(field(node,"object")),self.member_name(path,node),path,node))
        if kind in {"assignment_expression","augmented_assignment_expression"}:
            value=sub(field(node,"right"))
            if kind=="augmented_assignment_expression":value=self.merge(sub(field(node,"left")),value)
            self.bind(field(node,"left"),value,env,path,stack)
            # CommonJS object exports retain only syntactically known properties.
            if self.text(path,field(node,"left"))=="module.exports" and field(node,"right").type=="object" and env.get("module",EMPTY).ref=="commonjs-module:"+path:
                for pair in field(node,"right").named_children:
                    if pair.type=="pair":self.exports[path][self.text(path,field(pair,"key"))]=sub(field(pair,"value"))
                    elif pair.type=="shorthand_property_identifier":self.exports[path][self.text(path,pair)]=sub(pair)
            return value
        if kind in {"call_expression","new_expression"}:return self.call(node,env,path,stack,depth)
        if kind=="ternary_expression":
            condition=field(node,"condition");sub(condition)
            truth=self.truth(path,condition)
            if truth is not None:return sub(field(node,"consequence" if truth else "alternative"))
            return self.merge(sub(field(node,"consequence")),sub(field(node,"alternative")))
        if kind=="binary_expression":
            left,right=field(node,"left"),field(node,"right");operator=self.text(path,field(node,"operator"));value=sub(left)
            truth=self.truth(path,left)
            if operator=="&&" and truth is False or operator=="||" and truth is True:return value
            if operator=="??" and left.type in {"false","true","string","number","object","array"}|FUNCTION_TYPES:return value
            return self.append(replace(self.merge(value,sub(right)),ref=None,alternatives=()),path,node,"transform","Compose "+operator)
        if kind=="jsx_attribute" and node.named_children and self.text(path,node.named_children[0])=="dangerouslySetInnerHTML":
            value=self.merge(*(sub(n) for n in node.named_children[1:]))
            self.sink(path,node,"security.dom-html","Untrusted input reaches raw JSX HTML",value,"dangerouslySetInnerHTML bypasses normal JSX text escaping")
            return value
        value=self.merge(*(sub(n) for n in node.named_children))
        if kind in {"object","array"} and value.paths:
            self.note(path,"Aggregate object/array flow does not prove which selected field contains taint")
            value=replace(value,uncertain=True)
        return self.append(replace(value,ref=None,alternatives=()),path,node,"transform",kind)

    def call(self,node,env,path,stack,depth=0,forced=None,argument_values=None):
        callee_node=field(node,"function") or field(node,"constructor")
        callee=forced if forced is not None else self.resolved(self.expression(callee_node,env,path,stack,depth+1));ref=callee.ref or ""
        arguments=field(node,"arguments");nodes=list(arguments.named_children) if arguments else []
        args=argument_values if argument_values is not None else [self.expression(n,env,path,stack,depth+1) for n in nodes]
        if callee.uncertain:args=[replace(value,uncertain=True) for value in args]
        if any(n.type=="spread_element" for n in nodes):
            self.note(path,"Spread argument positions are approximated; no runtime arity resolution")
            args=[replace(value,uncertain=True) for value in args]
        if callee.alternatives:
            self.note(path,"Branch callable alternatives are conservatively joined")
            outputs=[]
            for target in callee.alternatives:
                if target in stack or len(stack)>=5:
                    self.exhausted.append("JS/TS call-depth/recursion budget exceeded");outputs.append(Value(uncertain=True))
                else:outputs.append(self.call(node,env,path,stack,depth+1,Value(callee.paths,ref=target,uncertain=True),args))
            return self.merge(*outputs)
        if ref.startswith("module:"):callee=self.resolved(self.exports.get(ref[7:],{}).get("default",EMPTY));ref=callee.ref or ""
        if ref in self.functions:
            if ref in stack or len(stack)>=5:
                self.exhausted.append("JS/TS call-depth/recursion budget exceeded");return replace(self.merge(*args),ref=None,alternatives=(),uncertain=True)
            returned=self.invoke(ref,[self.append(v,path,node,"argument","Pass argument to helper") for v in args],stack)
            return self.append(returned,path,node,"call-return","Result from direct helper")
        if ref=="require" and len(nodes)==1:
            module=self.literal(path,nodes[0])
            if module:return Value(ref=self.target(path,module))
            self.note(path,"Dynamic require target is unresolved")
        if ref in {"prompt","window.prompt","globalThis.prompt"}:return self.source(path,node,"Browser prompt input")
        if ref in {"request.json","request.text","request.formData"}:return self.source(path,node,"Assumed request reader: "+ref,True)
        first=args[0] if args else EMPTY
        if ref in {"eval","window.eval","globalThis.eval","Function"}:
            value=self.merge(*args) if ref=="Function" else first
            self.sink(path,node,"security.js-eval","Untrusted input reaches JavaScript execution",value,"Resolved built-in eval/Function API")
        name=self.display_name(path,callee_node)
        if ref.startswith("external:child_process."):
            method=ref.rsplit(".",1)[-1];shell=method in {"exec","execSync"}
            for option in nodes[1:]:
                if option.type=="object":
                    shell=shell or any(p.type=="pair" and self.text(path,field(p,"key"))=="shell" and field(p,"value").type=="true" for p in option.named_children)
            if shell and method in {"exec","execSync","execFile","execFileSync","spawn","spawnSync"}:
                self.sink(path,node,"security.js-shell-injection","Untrusted input reaches a shell command",first,"Resolved child_process shell API or literal shell:true")
        if ref in {"external:vm.runInContext","external:vm.runInNewContext","external:vm.runInThisContext","external:vm.compileFunction"}:
            self.sink(path,node,"security.js-vm-execution","Untrusted input reaches Node VM execution",first,"Node VM execution is not a security boundary for hostile JavaScript")
        if name.endswith((".query",".execute",".raw")):
            self.sink(path,node,"security.js-sql-injection","Untrusted input reaches a SQL-like query",first,"A query/execute/raw receiver is assumed to be a SQL API; type and parameter dialect are not proven")
        if name.endswith(".insertAdjacentHTML") and len(args)>1:
            self.sink(path,node,"security.dom-html","Untrusted input reaches HTML insertion",args[1],"HTML insertion API name; receiver type is not proven")
        if ref in {"document.write","document.writeln"}:
            self.sink(path,node,"security.dom-html","Untrusted input reaches document HTML",self.merge(*args),"Resolved document write API")
        value=self.merge(callee,*args)
        if value.paths:
            self.note(path,"Unresolved call/library transformation conservatively carries taint")
            label=ref or name if callee_node and callee_node.type in {"identifier","member_expression"} else "dynamic callable"
            return self.append(replace(value,ref=None,alternatives=(),uncertain=True),path,node,"unknown-call","Unresolved call: "+label[:100])
        return EMPTY

    def invoke(self,key,args=None,stack=()):
        self.tick();path,function=self.functions[key];self.analyzed.add(key);env=dict(self.bindings[path])
        if stack:self.note(path,"Closure captures, hoisting and runtime function dispatch are approximated")
        parameters=field(function,"parameters");parameters=list(parameters.named_children) if parameters else [field(function,"parameter")]
        # Function-scoped var declarations shadow module/built-in names before execution.
        pending=list(field(function,"body").named_children)
        while pending:
            node=pending.pop();self.tick()
            if node.type in FUNCTION_TYPES:continue
            if node.type=="variable_declaration":
                for declaration in node.named_children:
                    for name in self.names(path,field(declaration,"name")):env[name]=EMPTY
            pending.extend(node.named_children)
        for index,parameter in enumerate(parameters):
            if not parameter:continue
            target=field(parameter,"pattern") or parameter
            default=field(parameter,"value") or field(parameter,"right")
            name=self.text(path,target)
            if target.type=="rest_pattern":value=self.merge(*(args or [])[index:])
            elif args is not None and index<len(args):value=args[index]
            elif default:value=self.expression(default,env,path,stack)
            else:value=Value(ref="request") if args is None and name in {"req","request"} else EMPTY
            if target.type=="assignment_pattern":target=field(target,"left")
            label=name if target.type=="identifier" else "destructured/variadic parameter"
            if target.type!="identifier":self.note(path,"Destructured parameter entry provenance and element positions are incomplete")
            value=self.append(value,path,parameter,"argument","Bind helper parameter "+label[:80])
            self.bind(target,value,env,path,stack)
        body=field(function,"body")
        if body.type=="statement_block":_,returns,_=self.block(body,env,path,stack+(key,))
        else:returns=[self.expression(body,env,path,stack+(key,))]
        return self.merge(*returns)

    def block(self,node,env,path,stack,depth=0):
        if not node:return env,[],True
        if depth>80:raise Budget("JS/TS statement-depth budget exceeded")
        nodes=list(node.named_children) if node.type in {"program","statement_block","else_clause"} else [node]
        original=dict(env);shadowed=set();returns=[]
        for statement in nodes:
            declaration=field(statement,"declaration") if statement.type=="export_statement" else statement
            if declaration and declaration.type=="lexical_declaration":
                for d in declaration.named_children:
                    for name in self.names(path,field(d,"name")):shadowed.add(name);env[name]=EMPTY
            if declaration and declaration.type=="function_declaration":env[self.text(path,field(declaration,"name"))]=Value(ref=self.key(path,declaration))
        expr=lambda n:self.expression(n,env,path,stack)
        alive=True
        for statement in nodes:
            self.tick();kind=statement.type
            if kind in {"comment","interface_declaration","type_alias_declaration","empty_statement"}:continue
            if kind=="import_statement":self.imports(path,statement,env)
            elif kind=="export_statement":
                declaration=field(statement,"declaration")
                if declaration:env,values,alive=self.block(declaration,env,path,stack,depth+1);returns.extend(values)
                self.update_exports(path,statement,env)
            elif kind in {"lexical_declaration","variable_declaration"}:
                for d in statement.named_children:
                    if d.type=="variable_declarator":self.bind(field(d,"name"),expr(field(d,"value")),env,path,stack)
            elif kind in FUNCTION_TYPES:continue
            elif kind=="return_statement":
                value=self.merge(*(expr(n) for n in statement.named_children));returns.append(self.append(value,path,statement,"return","Return from helper"));alive=False;break
            elif kind=="if_statement":
                condition=field(statement,"condition");expr(condition)
                if condition.type=="parenthesized_expression" and condition.named_children:condition=condition.named_children[0]
                branches=[field(statement,"consequence"),field(statement,"alternative")]
                truth=self.truth(path,condition)
                if truth is not None:branches=[branches[0] if truth else branches[1]]
                outcomes=[self.block(b,dict(env),path,stack,depth+1) for b in branches]
                returns.extend(value for _,values,_ in outcomes for value in values)
                live=[e for e,_,live in outcomes if live]
                if not live:alive=False;break
                env=self.join(*live)
            elif kind in {"for_statement","for_in_statement","while_statement","do_statement"}:
                self.note(path,"Loop iterations and break/continue paths are conservatively approximated")
                if kind in {"while_statement","for_statement"} and self.truth(path,field(statement,"condition")) is False:continue
                initial=dict(env);state=dict(env)
                init=field(statement,"initializer")
                if init:state,_,_=self.block(init,state,path,stack,depth+1)
                for _ in range(3):
                    before=dict(state)
                    if kind=="for_in_statement":self.bind(field(statement,"left"),self.expression(field(statement,"right"),state,path,stack),state,path,stack)
                    self.expression(field(statement,"condition"),state,path,stack)
                    after,values,_=self.block(field(statement,"body"),dict(state),path,stack,depth+1);returns.extend(values)
                    self.expression(field(statement,"increment"),after,path,stack)
                    state=self.join(initial,after)
                    if state==before:break
                else:self.exhausted.append("JS/TS loop fixed-point budget exceeded")
                env=state
            elif kind in {"break_statement","continue_statement","throw_statement"}:
                for child in statement.named_children:expr(child)
                alive=False;break
            elif kind in {"program","statement_block","else_clause"}:
                env,values,alive=self.block(statement,env,path,stack,depth+1);returns.extend(values)
            else:
                for child in statement.named_children:
                    if child.type.endswith("_statement") or child.type=="statement_block":
                        self.note(path,"Unsupported control-flow branch is approximated")
                        _,values,_=self.block(child,dict(env),path,stack,depth+1);returns.extend(values)
                    else:expr(child)
            if not alive:break
        if node.type=="statement_block":
            for name in shadowed:
                if name in original:env[name]=original[name]
                else:env.pop(name,None)
        return env,returns,alive

    def run(self):
        try:
            self.index()
            for path,tree in self.trees.items():
                env,_,_=self.block(tree.root_node,dict(self.bindings[path]),path,())
                self.bindings[path]=env
            for key in self.functions:self.invoke(key)
        except (Budget,RecursionError) as exc:self.exhausted.append(str(exc) if isinstance(exc,Budget) else "JS/TS recursion limit")
        issues=[]
        for item in self.issues.values():
            traces=item.pop("paths")
            item["dataflow"]={"kind":"bounded-js-ts-taint","version":1,"traces":[[asdict(s) for s in trace] for trace in traces],
                "uncertain":item["uncertain"],"assumption":item.pop("assumption"),"caveat":"Static modeled path; runtime reachability, path feasibility and complete coverage are not established."}
            issues.append(item)
        return {"issues":issues,"coverage":{"status":"incomplete" if self.exhausted else "bounded","budgetExceeded":bool(self.exhausted),
            "reasons":list(dict.fromkeys(self.exhausted)),"files":len(self.trees),"functionsIndexed":len(self.functions),"functionsAnalyzed":len(self.analyzed),
            "nodes":self.nodes,"operations":self.operations,"traces":len(issues),"durationMs":round((time.monotonic()-self.started)*1000),
            "limitations":[{"path":p,"message":m,"count":n} for (p,m),n in list(self.notes.items())[:40]],
            "scope":"Native JS/JSX/TS/TSX explicit/assumed sources and direct helpers; no type, framework, runtime or whole-program proof"}}


def fingerprint():
    if digest(WORKER.read_bytes())!=LOADED_HASH:raise ValueError("Analysis code changed on disk; restart Rivet before analysis or verification")
    return LOADED_HASH


def scan(files,parsed):
    from . import parsing
    selected={p:s for p,s in files.items() if Path(p).suffix in parsing.EXTENSIONS}
    if not selected:return {"issues":[],"coverage":{"status":"not-applicable","budgetExceeded":False,"files":0,"reasons":[]}}
    missing=[p for p in selected if parsed.get(p,{}).get("status")!="parsed"]
    valid={p:s for p,s in selected.items() if p not in missing}
    if not valid:return {"issues":[],"coverage":{"status":"unavailable" if all(parsed.get(p,{}).get("status")=="unavailable" for p in missing) else "incomplete",
        "budgetExceeded":any(parsed.get(p,{}).get("status")!="unavailable" for p in missing),"files":0,"reasons":["Native dataflow unavailable for "+p for p in missing][:40]}}
    key=digest(json.dumps(valid,sort_keys=True)+fingerprint()+parsing.fingerprint())
    with LOCK:cached=CACHE.get(key)
    if cached:result=json.loads(cached)
    else:
        from .verification import execute
        execution=execute(WORKER.parent,["{python}","-I",str(WORKER)],timeout=15,input_bytes=json.dumps(valid).encode(),output_limit=256_000,retain_limit=256_000)
        try:
            if execution["status"]!="passed" or execution["outputTruncated"]:raise ValueError()
            result=json.loads(execution["output"])
            if not isinstance(result,dict) or not isinstance(result.get("issues"),list) or len(result["issues"])>200 or not isinstance(result.get("coverage"),dict):raise ValueError()
            if result["coverage"].get("status") not in {"bounded","incomplete"} or type(result["coverage"].get("budgetExceeded")) is not bool:raise ValueError()
            coverage=result["coverage"]
            if (coverage["status"]=="incomplete")!=coverage["budgetExceeded"]:raise ValueError()
            for name,maximum in {"files":400,"functionsIndexed":300,"functionsAnalyzed":300,"nodes":60_001,"operations":75_001,"traces":200,"durationMs":15_000}.items():
                if type(coverage.get(name)) is not int or not 0<=coverage[name]<=maximum:raise ValueError()
            if coverage["files"]!=len(valid) or coverage["traces"]!=len(result["issues"]) or coverage["functionsAnalyzed"]>coverage["functionsIndexed"]:raise ValueError()
            if not isinstance(coverage.get("reasons"),list) or len(coverage["reasons"])>80 or any(not isinstance(r,str) or len(r)>300 for r in coverage["reasons"]):raise ValueError()
            if not isinstance(coverage.get("limitations"),list) or len(coverage["limitations"])>40:raise ValueError()
            for limitation in coverage["limitations"]:
                if limitation["path"] not in valid and limitation["path"]!="*":raise ValueError()
                if not isinstance(limitation["message"],str) or len(limitation["message"])>500 or type(limitation["count"]) is not int or limitation["count"]<1:raise ValueError()
            for issue in result["issues"]:
                if issue["path"] not in valid or type(issue["line"]) is not int or not 1<=issue["line"]<=len(valid[issue["path"]].splitlines()):raise ValueError()
                if issue["rule"] not in {"security.js-eval","security.dom-html","security.js-shell-injection","security.js-vm-execution","security.js-sql-injection"}:raise ValueError()
                if type(issue.get("uncertain")) is not bool or not isinstance(issue["title"],str) or len(issue["title"])>200:raise ValueError()
                flow=issue["dataflow"]
                if flow["kind"]!="bounded-js-ts-taint" or not isinstance(flow["traces"],list) or not 1<=len(flow["traces"])<=3:raise ValueError()
                if not isinstance(flow["assumption"],str) or len(flow["assumption"])>500:raise ValueError()
                for trace in flow["traces"]:
                    if not 1<=len(trace)<=32:raise ValueError()
                    for step in trace:
                        if step["path"] not in valid or type(step["line"]) is not int or not 1<=step["line"]<=len(valid[step["path"]].splitlines()) or not isinstance(step["label"],str) or len(step["label"])>160:raise ValueError()
                        if step["kind"] not in {"source","argument","assignment","transform","unknown-call","call-return","return","sink"}:raise ValueError()
                    if trace[0]["kind"]!="source" or trace[-1]["kind"]!="sink":raise ValueError()
            with LOCK:
                if result["coverage"]["status"]=="bounded":CACHE[key]=json.dumps(result)
                while len(CACHE)>8:CACHE.popitem(last=False)
        except (ValueError,KeyError,TypeError,AttributeError,RecursionError):
            result={"issues":[],"coverage":{"status":"incomplete","budgetExceeded":True,"files":len(valid),"reasons":["JS/TS flow worker failed, timed out or exceeded its output contract"]}}
    if missing:
        result["coverage"].update(status="incomplete",budgetExceeded=True)
        result["coverage"]["reasons"].extend("Native dataflow omitted "+p for p in missing[:40])
    return result


def main():
    from rivet.parser_worker import GRAMMARS
    from tree_sitter import Language,Parser
    raw=sys.stdin.buffer.read(4_000_001)
    if len(raw)>4_000_000:raise ValueError()
    files=json.loads(raw)
    if not isinstance(files,dict) or len(files)>400 or sum(len(s.encode()) for s in files.values())>2_000_000:raise ValueError()
    parsers={};trees={}
    for path,source in files.items():
        if not isinstance(path,str) or not isinstance(source,str) or len(source.encode())>96_000:raise ValueError()
        key=GRAMMARS[PurePosixPath(path).suffix]
        if key not in parsers:parsers[key]=Parser(Language(getattr(importlib.import_module(key[0]),key[1])()))
        tree=parsers[key].parse(source.encode())
        if not tree or tree.root_node.has_error:raise ValueError()
        trees[path]=tree
    print(json.dumps(JavaScriptFlow(trees,files).run(),ensure_ascii=False))


if __name__=="__main__":
    try:main()
    except Exception:
        print('{"error":"JS/TS flow worker refused incomplete input or model failure"}');raise SystemExit(2)
