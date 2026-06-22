#@category Analysis
#@author ReactAgent
import ghidra.app.util.headless.HeadlessScript
import json

def run():
    output = {}
    func_list = []
    str_list = []
    danger_funcs = ["gets", "scanf", "strcpy", "strcat", "sprintf"]

    # 提取全部函数
    func_mgr = currentProgram.getFunctionManager()
    funcs = func_mgr.getFunctions(True)
    for f in funcs:
        func_list.append({
            "name": f.getName(),
            "address": f.getEntryPoint().toString(),
            "call_refs": [ref.getFromAddress().toString() for ref in f.getCallingReferences()]
        })

    # 提取字符串
    str_data = currentProgram.getListing().getDefinedData(True)
    for data in str_data:
        if data.getDataType().getName().startswith("char"):
            try:
                s = data.getValue().toString()
                str_list.append(s)
            except:
                pass

    # 危险函数调用定位
    hit_danger = []
    for f in func_list:
        if f["name"] in danger_funcs:
            hit_danger.append(f)

    output["functions"] = func_list
    output["strings"] = str_list
    output["danger_calls"] = hit_danger
    print(json.dumps(output, ensure_ascii=False))

run()