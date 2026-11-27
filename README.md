# RepoReady

RepoReady 是一个本地运行的 GitHub 仓库接入体检工具。输入公开仓库主页链接，即可查看默认分支当前提交的接入就绪度、主要风险和检查依据。

## 本地启动

需要 Python 3.11 或更新版本，以及访问 GitHub 的网络连接。

在 PowerShell 中运行：

~~~powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
~~~

打开 [本地体检页面](http://127.0.0.1:8000/)，输入仓库主页链接，或用「填入示例」测试公开仓库。FastAPI 的接口文档位于 [本地 API 文档](http://127.0.0.1:8000/docs)。

### API

~~~powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/api/scans -ContentType 'application/json' -Body '{"repository_url":"https://github.com/pallets/flask"}'
~~~

## 检查与评分

| 维度 | 满分 | 评分依据 |
| --- | --- | --- |
| 接入完整度 | 40 | README、依赖清单、启动入口、启动说明各 10 分。依赖和启动规则优先适配 Python、Node.js |
| 跨平台可移植性 | 30 | 启动流程引用 Windows 相关脚本、非文档文本中的疑似本机绝对路径会扣分 |
| 敏感信息风险 | 30 | 环境变量文件入库和疑似凭证触发扣分。凭证值脱敏，严重程度与置信度分别呈现 |

低风险和提示项不扣分。同类风险设置扣分上限。测试目录中的环境文件按低风险提示，文件中的疑似凭证仍按内容独立判断。未读完文件或有接入项无法判断时，报告将分数标为暂定。敏感信息规则根据文本特征判断。

扫描固定到默认分支的提交 SHA，从 GitHub 源码归档读取文件。扫描范围取决于归档收录的内容。资源上限为 25 MiB 下载、50,000 个归档文件、3,000 次文件内容读取、单文件 512 KiB、累计文本读取 32 MiB。单次请求使用 60 秒处理预算。GitHub 限流和下载超限有独立提示。

## 验收

~~~powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
~~~

测试用模拟 GitHub 响应和内存 ZIP 验证接口、文件扫描、风险脱敏、暂定评分及异常处理。实施顺序见 [执行计划](PLAN.md)。
