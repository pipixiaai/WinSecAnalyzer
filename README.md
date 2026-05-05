# WinSecAnalyzer — Windows 安全分析工具

[![.NET](https://img.shields.io/badge/.NET-8.0-512BD4?logo=dotnet)](https://dotnet.microsoft.com/)
[![WPF](https://img.shields.io/badge/UI-WPF-blue)](https://github.com/dotnet/wpf)
[![MiMo AI](https://img.shields.io/badge/AI-MiMo_V2-FF6900)](https://mimo.mi.com/)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

面向安全分析、应急响应、DFIR 从业人员的 **图形化 Windows 安全分析工具**。通过调用 Windows 系统 API 获取主机安全信息，结合 **小米 MiMo 大模型** 生成智能分析报告，无需记忆繁杂的 Windows 事件 ID，大幅降低安全分析门槛。

> 🔥 本项目已接入 [小米 MiMo 大模型](https://mimo.mi.com/)，支持通过 MiMo API 一键生成专业 DFIR 分析报告。

## 功能模块

| 模块 | 功能 |
|------|------|
| **进程分析** | 进程列表、DLL 模块查看、进程终止、文件定位、MD5 计算 |
| **外连分析** | TCP/UDP 连接监控、进程关联、可疑外连识别 |
| **主机信息** | 用户账户（隐藏账户检测）、计划任务、Windows 服务、启动项、镜像劫持 (IFEO) |
| **日志分析** | 10+ 类预设安全事件分类、Windows EventLog 查询、最近打开文件追踪 |
| **门罗币查杀** | 矿池网络连接检测、进程命令行 Stratum 协议检测、DNS 缓存/Hosts 文件矿池域名检测 |
| **AI 分析** 🆕 | **DeepSeek / 小米 MiMo 双模型**一键生成安全报告 + 微步在线 IP 威胁情报查询 |

## AI 能力（MiMo 集成说明）

本项目深度集成 **小米 MiMo 大模型**，在「AI 分析 → 智能分析报告」模块中：

1. 自动采集主机进程、网络连接、用户账户、启动项、服务等安全数据
2. 组装为结构化上下文 Prompt
3. 调用 **MiMo Chat Completions API** (`api.xiaomimimo.com/v1/chat/completions`)
4. 生成包含以下内容的专业 Markdown 报告：
   - 总体威胁评估与风险等级
   - 可疑进程、异常父子进程关系分析
   - 可疑外连、C2 通信特征识别
   - 隐藏账户、异常启动项审计
   - 威胁检测结果汇总
   - 具体处置建议与加固步骤
   - IOC（威胁指标）摘要提取

**MiMo API 调用特点**：
- 兼容 OpenAI SDK 格式，通过 `api-key` Header 认证
- 模型：`mimo-v2-flash`（默认，可在 UI 中切换为 `mimo-v2.5` 等）
- Agent 场景自动关闭 thinking 模式 (`thinking: {type: "disabled"}`)，避免上下文耗尽
- 支持用户自定义 API Key，Key 仅存储在本地内存中

> 💡 **小米 MiMo 百万 Token 激励计划**：本项目作为 Windows 桌面安全工具参与了 [MiMo 百万 Token 激励计划](https://100t.xiaomimimo.com/)，将 AI 能力落地到专业安全分析场景。

## 截图

（运行 `WinSecAnalyzer.exe` 后，可通过各模块顶部工具栏操作）

## 技术栈

- **语言**：C# 12
- **框架**：.NET 8.0 + WPF
- **架构**：MVVM（CommunityToolkit.Mvvm 源码生成器）
- **AI 模型**：
  - [小米 MiMo V2](https://mimo.mi.com/) — 智能安全报告生成
  - [DeepSeek](https://www.deepseek.com/) — 备用 AI 模型
- **威胁情报**：[微步在线 ThreatBook](https://x.threatbook.com/) API v3 场景检测
- **Windows API**：P/Invoke 调用 kernel32 / iphlpapi / advapi32 / netapi32 / psapi
- **事件日志**：`System.Diagnostics.Eventing.Reader.EventLogReader` + XPath 查询

## 快速开始

### 环境要求

- Windows 10 / 11 (x64)
- [.NET 8.0 SDK](https://dotnet.microsoft.com/download/dotnet/8.0)
- 管理员权限（部分功能需读取系统日志和进程信息）

### 编译运行

```bash
git clone https://github.com/your-username/WinSecAnalyzer.git
cd WinSecAnalyzer
dotnet restore
dotnet build
dotnet run
```

或使用 Visual Studio 2022 打开 `WinSecAnalyzer.csproj`，按 F5 运行。

### 使用 AI 分析功能

1. 启动后点击左侧「AI 分析」
2. 在「智能分析报告」Tab 中，从下拉框选择 **小米 MiMo**（或 DeepSeek）
3. 填写你的 API Key（从 [MiMo 开放平台](https://platform.xiaomimimo.com/) 获取）
4. 勾选需要分析的数据源，点击「生成分析报告」

## 项目结构

```
WinSecAnalyzer/
├── Helpers/NativeMethods.cs         # P/Invoke 声明（进程/网络/注册表/用户/服务）
├── Models/                          # 12 个数据模型
├── Services/                        # 7 个服务层
│   ├── ProcessService.cs            # 进程枚举/DLL/MD5
│   ├── NetworkService.cs            # TCP/UDP 连接表
│   ├── HostInfoService.cs           # 用户/任务/服务/启动项/IFEO
│   ├── EventLogService.cs           # Windows 事件日志 + 最近文件
│   ├── ThreatScanService.cs         # 门罗币挖矿检测
│   ├── ThreatBookService.cs         # 微步威胁情报 API
│   └── AiChatService.cs             # MiMo / DeepSeek 通用 AI 服务
├── ViewModels/                      # 6 个 ViewModel（MVVM）
├── Views/                           # 6 个 UserControl 视图
├── Converters/                      # WPF 值转换器
├── MainWindow.xaml                  # 主窗口（侧边栏导航 + ContentControl）
└── App.xaml                         # 全局样式 + DataTemplate 映射
```

## 外部 API 依赖

| 服务 | 用途 | 配置方式 |
|------|------|---------|
| **小米 MiMo** | AI 安全报告生成 | UI 中填写 API Key |
| **DeepSeek** | AI 安全报告（备用） | UI 中填写 API Key |
| **微步 ThreatBook** | IP 威胁情报查询 | UI 中填写 API Key |

所有 API Key 均由用户在图形界面中自行填写，**不内置、不上传、不收集**。

## License

MIT License

---

