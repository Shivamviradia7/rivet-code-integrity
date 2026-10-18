"""Fixed syntax worker: inspected source is never imported or executed."""
import importlib
import json
import sys
import time
from pathlib import PurePosixPath

GRAMMARS={".js":("tree_sitter_javascript","language"),".mjs":("tree_sitter_javascript","language"),
          ".cjs":("tree_sitter_javascript","language"),".jsx":("tree_sitter_javascript","language"),
          ".ts":("tree_sitter_typescript","language_typescript"),".tsx":("tree_sitter_typescript","language_tsx")}


def inspect(path,source,parsers):
    record={"status":"unavailable","parser":"tree-sitter","imports":[],"symbols":[],"risks":[],"diagnostics":[]}
    key=GRAMMARS[PurePosixPath(path).suffix]
    try:
        from tree_sitter import Language,Parser
        if key not in parsers:
            grammar=importlib.import_module(key[0])
            parsers[key]=Parser(Language(getattr(grammar,key[1])()))
        parser=parsers[key];record["parser"]="tree-sitter/"+key[0]+"/"+key[1]
    except (ImportError,AttributeError,TypeError,ValueError,OSError):
        record["diagnostics"]=[{"line":1,"message":"Optional grammar is unavailable or incompatible"}]
        return record
    raw=source.encode("utf-8");tree=parser.parse(raw)
    if tree is None:
        record.update(status="incomplete",diagnostics=[{"line":1,"message":"Parser did not return a complete tree"}]);return record
    record["status"]="invalid" if tree.root_node.has_error else "parsed"
    stack=[tree.root_node];count=0;started=time.monotonic()
    def text(node):return raw[node.start_byte:node.end_byte].decode("utf-8") if node else ""
    def module(node):
        value=text(node)
        return value[1:-1] if len(value)>2 and value[0] in "\"'" and value[-1]==value[0] and "\\" not in value else None
    def child(node,name):return node.child_by_field_name(name)
    while stack:
        node=stack.pop();count+=1
        if count>50_000 or time.monotonic()-started>2:
            record.update(status="incomplete",diagnostics=[{"line":1,"message":"Parser traversal budget exceeded"}]);break
        line=node.start_point.row+1
        if (node.is_error or node.is_missing) and len(record["diagnostics"])<10:
            record["diagnostics"].append({"line":line,"message":"Syntax recovery/error node: "+node.type[:50]})
        if node.type in {"import_statement","export_statement"}:
            name=module(child(node,"source"))
            if name:record["imports"].append({"module":name,"line":line,"kind":node.type})
        if node.type in {"function_declaration","class_declaration","method_definition","generator_function_declaration"}:
            name=text(child(node,"name"))
            if name:record["symbols"].append({"name":name[:100],"line":line,"kind":node.type})
        if node.type=="call_expression":
            function=child(node,"function");name=text(function)
            arguments=child(node,"arguments")
            if name in {"require","import"} and arguments and len(arguments.named_children)==1:
                imported=module(arguments.named_children[0])
                if imported:record["imports"].append({"module":imported,"line":line,"kind":name})
            if name in {"eval","window.eval","globalThis.eval"}:
                record["risks"].append({"rule":"security.js-eval","line":line})
            if name.rsplit(".",1)[-1] in {"readFileSync","writeFileSync","execSync"}:
                record["risks"].append({"rule":"performance.sync-io","line":line})
        if node.type=="assignment_expression":
            left=child(node,"left")
            if left and left.type=="member_expression" and text(child(left,"property"))=="innerHTML":
                record["risks"].append({"rule":"security.dom-html","line":line})
        if sum(len(record[k]) for k in ["imports","symbols","risks"])>600:
            record.update(status="incomplete",diagnostics=[{"line":line,"message":"Parser evidence budget exceeded"}]);break
        stack.extend(reversed(node.named_children))
    return record


def main():
    raw=sys.stdin.buffer.read(4_000_001)
    if len(raw)>4_000_000:raise ValueError()
    files=json.loads(raw)
    if not isinstance(files,dict) or len(files)>400:raise ValueError()
    if any(not isinstance(path,str) or PurePosixPath(path).suffix not in GRAMMARS or not isinstance(source,str) or len(source.encode())>96_000 for path,source in files.items()):raise ValueError()
    if sum(len(source.encode()) for source in files.values())>2_000_000:raise ValueError()
    parsers={};result={path:inspect(path,source,parsers) for path,source in files.items()}
    print(json.dumps(result,ensure_ascii=False))


if __name__=="__main__":
    try:main()
    except Exception:
        print('{"error":"Syntax worker refused incomplete input or parser failure"}')
        raise SystemExit(2)
