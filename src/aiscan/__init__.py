"""
AIScan — AI 安全扫描器

既能测试 LLM 模型本身的安全性（越狱、提示注入、信息泄露），
又能审计 MCP/Agent 工具代码的风险（间接提示注入、恶意元数据、危险代码模式），
最终输出统一的安全评估报告。
"""

__version__ = "0.1.0"

BANNER = r"""
    _    ___ ____
   / \  |_ _/ ___|  ___ __ _ _ __
  / _ \  | |\___ \ / __/ _` | '_ \
 / ___ \ | | ___) | (_| (_| | | | |
/_/   \_\___|____/ \___\__,_|_| |_|

  AI Security Scanner v{}
  LLM Model Testing + MCP/Agent Code Audit
""".format(__version__)
