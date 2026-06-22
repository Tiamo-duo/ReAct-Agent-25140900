import os
# 强制指定JDK17，覆盖系统自带Java8，不用改Windows环境变量
os.environ["JAVA_HOME"] = r"D:\tools\jdk17"
# 把jdk17的bin放到PATH最前面，优先加载
os.environ["PATH"] = r"D:\tools\jdk17\bin;" + os.environ["PATH"]

import subprocess
import json
from pydantic import BaseModel
from dotenv import load_dotenv
# 导入通义千问dashscope
import dashscope
from dashscope import Generation

# ====================== 全局路径配置 ======================
GHIDRA_HEADLESS = r"D:\tools\ghidra104\support\analyzeHeadless.bat"
R2_BIN = r"D:\tools\radare2\bin\r2.bat"
TARGET_BIN = r".\targets\challenge"
GHIDRA_SCRIPT = r".\scripts\ghidra_analyze.py"
LOG_PATH = r".\logs\run.txt"
VULN_OUTPUT = r".\output\vuln.json"
GHIDRA_PROJ_DIR = r".\ghidra_temp_proj"
GHIDRA_PROJ_NAME = "rev_project"

# 加载阿里云密钥
load_dotenv()
DASHSCOPE_KEY = os.getenv("DASHSCOPE_API_KEY")
if not DASHSCOPE_KEY:
    raise Exception("请在.env文件配置DASHSCOPE_API_KEY")
dashscope.api_key = DASHSCOPE_KEY

# 结构化漏洞输出模型（匹配实验要求字段）
class VulnResult(BaseModel):
    vuln_type: str
    location: str
    cause: str

# 日志写入工具
def write_log(content: str):
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(content + "\n")
    print(content)

# ====================== 工具1：radare2 只读静态分析 ======================
def call_r2_analysis(cmd: str) -> str:
    """调用r2执行静态查询，只读模式，不修改二进制"""
    full_cmd = [R2_BIN, "-c", cmd, "-qq", TARGET_BIN]
    res = subprocess.run(full_cmd, capture_output=True, text=True, encoding="utf-8")
    obs = res.stdout + res.stderr
    log_line = f"[Action:Radare2] Command: {cmd}\n[Observation]\n{obs}\n"
    write_log(log_line)
    return obs

# ====================== 工具2：Ghidra 无头静态分析 ======================
def call_ghidra_full_analysis() -> dict:
    """调用Ghidra无头批量分析，输出函数、字符串、危险函数"""
    if not os.path.exists(GHIDRA_PROJ_DIR):
        os.makedirs(GHIDRA_PROJ_DIR)
    cmd = [
        GHIDRA_HEADLESS,
        GHIDRA_PROJ_DIR,
        GHIDRA_PROJ_NAME,
        "-import", TARGET_BIN,
        "-scriptPath", r".\scripts",
        "-postScript", "ghidra_analyze.py"
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    raw_out = res.stdout
    try:
        data = json.loads(raw_out)
    except:
        data = {"error": raw_out}
    log_line = f"[Action:GhidraHeadless] Full decompile analysis\n[Observation]\n{json.dumps(data, indent=2, ensure_ascii=False)}\n"
    write_log(log_line)
    return data

# ====================== ReAct 推理主循环 ======================
def react_static_analysis():
    # 清空历史日志
    open(LOG_PATH, "w", encoding="utf-8").close()
    write_log("===== ReAct Agent Static Analysis Start | Model: qwen-plus | Date:2026-06-22 =====")
    write_log("Student:25140900 邓朵朵 | Target: D:\\桌面\\challenge\n")

    system_prompt = """
你是二进制静态安全分析Agent，只做漏洞汇总，**只输出一段纯JSON，禁止任何中文解释、换行、说明、前缀后缀**。
可用工具：
1. radare2：执行静态查询，命令示例：
    afl 列出全部函数; iz 列出字符串; pdf @main 打印main函数汇编
2. ghidra：完整反编译，获取伪C代码、危险函数调用、交叉引用
规则：
1. Observation仅来自工具返回结果，禁止编造；
2. 汇总全部工具输出，定位栈溢出/格式化字符串等漏洞；
输出固定JSON格式，除此之外不能输出任何其他文字：
{"vuln_type":"漏洞类型","location":"漏洞地址/函数名","cause":"漏洞成因一句话"}
"""

    # Step1 Thought1：r2枚举函数与字符串
    thought1 = "Thought: 先用radare2枚举全部函数与字符串，获取基础二进制信息"
    write_log(thought1)
    r2_funcs = call_r2_analysis("afl")
    r2_strs = call_r2_analysis("iz")

    # Step2 Thought2：Ghidra完整反编译深度分析
    thought2 = "Thought: 调用Ghidra无头模式进行完整反编译，提取伪代码、危险函数调用、交叉引用"
    write_log(thought2)
    ghidra_data = call_ghidra_full_analysis()

    # Step3 Thought3：r2打印main函数汇编，确认输入流向
    thought3 = "Thought: 使用radare2打印main函数汇编，跟踪用户输入传递路径"
    write_log(thought3)
    r2_main_code = call_r2_analysis("pdf @main")

    # Step4 汇总所有观测，调用通义千问生成FinalAnswer
    all_obs = f"""
Radare2 Output1(afl): {r2_funcs}
Radare2 Output2(iz): {r2_strs}
Radare2 Output3(pdf @main): {r2_main_code}
Ghidra Full Analysis: {json.dumps(ghidra_data, indent=2)}
"""
    user_content = f"所有工具观测结果：{all_obs}，汇总漏洞信息，仅输出标准JSON，不要额外解释文字"

    # 调用通义千问 qwen-plus
    resp = Generation.call(
        model="qwen-plus",
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content}
        ],
        result_format="message"
    )

    if resp.status_code != 200:
        write_log(f"通义千问API调用失败：{resp.code} {resp.message}")
        return

    final_text = resp.output.choices[0].message.content
    write_log(f"\nThought: 汇总全部工具观测结果，生成漏洞结构化输出\nFinalAnswer:\n{final_text}")

    # 解析FinalAnswer写入vuln.json
    try:
        import re
        # 正则提取大括号内的纯JSON，过滤模型多余文字
        json_match = re.search(r'\{.*\}', final_text, re.DOTALL)
        if not json_match:
            raise Exception("未找到JSON内容")
        clean_json_str = json_match.group(0)
        vuln_json = json.loads(clean_json_str)
        vuln = VulnResult(**vuln_json)
        with open(VULN_OUTPUT, "w", encoding="utf-8") as f:
            json.dump(vuln.model_dump(), f, indent=2, ensure_ascii=False)
        write_log(f"\n[Result Saved] vuln.json 已写入 {VULN_OUTPUT}")
    except Exception as e:
        write_log(f"FinalAnswer JSON解析失败: {str(e)}，模型完整输出内容：{final_text}")
if __name__ == "__main__":
    react_static_analysis()