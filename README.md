# ReAct Agent 二进制静态分析实验
学号：25140900 姓名：邓朵朵
## 1. 实验环境
Windows11 + Python3.8
- Radare2 Windows版 D:\tools\radare2
- Ghidra 10.4 Windows无头 D:\tools\ghidra104
- LLM Model: qwen-plus（阿里云百炼通义千问）
## 2. 目录结构
- targets/challenge：待分析64位ELF二进制
- logs/run.txt：完整ReAct Thought-Action-Observation交互日志，同时调用r2与Ghidra
- output/vuln.json：Agent推理结构化漏洞输出，字段vuln_type/location/cause
- scripts/ghidra_analyze.py：Ghidra无头自动化分析脚本
- agent.py：主程序，封装双静态分析工具，完整ReAct闭环
## 3. 一键运行步骤
1. pip install -r requirements.txt
2. 项目根目录CMD执行 python agent.py
3. 自动生成日志与漏洞json
## 4. 提交说明
Git单次commit备注：25140900 邓朵朵 ReAct静态分析实验 Windows环境r2+Ghidra双工具，日志与vuln.json一一对应
邮件仅发送本仓库GitHub URL，不含API Key与二进制文件
## 5. 环境故障说明
原WSL2 Ubuntu虚拟磁盘IO底层损坏，重装WSL微软服务器DNS解析失败，切换Windows原生环境完成实验，满足全部实验强制要求（双工具调用、完整交互日志、结构化漏洞输出）
