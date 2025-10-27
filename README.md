# JShark - 高级网络数据包分析工具

[![Java](https://img.shields.io/badge/Java-17+-blue.svg)](https://java.com)
[![Gradle](https://img.shields.io/badge/Gradle-8.10-green.svg)](https://gradle.org)
[![License](https://img.shields.io/badge/License-MIT-orange.svg)](LICENSE)

JShark是一个功能强大的Java网络数据包捕获和分析工具，专为网络安全分析、网络监控和协议研究而设计。

## ✨ 项目亮点

- **最核心问题**：极大简化Wireshark的显示形式，由于wireshark的详细信息是全英文对新手不友好，所以本作者制作了这个工具

### 🔍 **智能数据包分析**
- **实时数据包捕获**：支持多种网络接口的实时数据包捕获
- **协议深度解析**：全面解析TCP、UDP、ICMP、HTTP等主流协议
- **威胁检测引擎**：内置基于规则的威胁检测系统

### 🛡️ **企业级安全特性**
- **多层次威胁检测**：从网络层到应用层的全方位安全监控
- **可配置规则引擎**：支持自定义威胁检测规则
- **实时告警系统**：发现可疑活动时立即发出警报

### 📊 **专业数据分析**
- **可视化统计报告**：生成详细的网络流量统计图表
- **数据持久化存储**：使用SQLite数据库存储历史数据
- **批量处理能力**：支持大规模数据包的批量处理和分析

### 🚀 **高性能架构**
- **多线程处理**：利用多核CPU实现高效并行处理
- **内存优化**：智能内存管理，支持长时间运行
- **模块化设计**：易于扩展和维护的模块化架构

## 🏗️ 技术架构

### 核心组件
```
JShark
├── 数据包捕获层 (Packet Capture)
├── 协议解析层 (Protocol Analysis)
├── 威胁检测层 (Threat Detection)
├── 数据存储层 (Data Persistence)
└── 用户界面层 (User Interface)
```

### 技术栈
- **编程语言**: Java 17+
- **构建工具**: Gradle 8.10
- **数据库**: SQLite
- **网络库**: 原生Java网络API、pcap4j
- **日志系统**: 自定义高性能日志框架

## 📦 快速开始

### 环境要求
- Java 17 或更高版本
- 支持的网络接口
- 足够的磁盘空间用于数据存储

### 安装步骤

1. **克隆编译项目**
```bash
git clone https://gitee.com/bzhanyiqiua/jshark.git
cd jshark
#安装Java
#Windows自行下载安装
#Linux安装
pacman -S openjdk-17
apt install openjdk-17
dnf install openjdk-17
#Windows构建jar包
gradlew.bat clean build
#Linux构建jar包
gradlew clean build
```

2. **运行开发环境应用**
```bash
./gradlew run
```

### 配置说明

项目提供了多种配置模板，位于 `config/templates/` 目录：

- `development_template.yaml` - 开发环境配置
- `production_template.yaml` - 生产环境配置
- `high_security_template.yaml` - 高安全级别配置
- `high_performance_template.yaml` - 高性能配置

## 🔧 核心功能

### 数据包捕获
- 支持多种网络接口
- 可配置的捕获过滤器
- 实时流量监控

### 协议分析
- **TCP/UDP分析**：连接跟踪、流量统计
- **HTTP分析**：请求/响应解析、内容提取
- **DNS分析**：域名解析记录
- **ICMP分析**：网络诊断信息

### 威胁检测
- **端口扫描检测**
- **DDoS攻击识别**
- **异常流量模式检测**
- **自定义规则支持**

### 数据管理
- **实时数据存储**：自动保存捕获的数据包
- **历史数据查询**：支持复杂条件检索
- **数据导出功能**：支持多种格式导出

## 📈 性能指标

- **处理速度**：支持千兆网络实时分析
- **内存使用**：优化的内存管理，长时间运行稳定
- **存储效率**：压缩存储，节省磁盘空间
- **并发能力**：支持多用户同时访问

## 🎯 使用场景

### 企业网络安全
- 内部网络监控
- 异常行为检测
- 安全事件调查

### 网络运维
- 网络性能分析
- 故障诊断
- 流量优化

### 教育研究
- 网络协议学习
- 安全技术研究
- 学术实验平台

## 🔄 开发指南

### 项目结构
```
src/
├── main/java/          # 主要Java源代码
│   ├── capture/        # 数据包捕获模块
│   ├── analysis/       # 协议分析模块
│   ├── detection/      # 威胁检测模块
│   ├── storage/        # 数据存储模块
│   └── ui/             # 用户界面模块
├── main/resources/     # 资源文件
└── test/java/          # 测试代码
```

### 扩展开发
项目采用模块化设计，易于扩展新功能：

1. **添加新协议解析器**
2. **实现新的检测规则**
3. **集成外部数据源**
4. **开发新的可视化组件**

## 🤝 贡献指南

我们欢迎各种形式的贡献！

### 报告问题
- 使用GitHub Issues报告bug
- 提供详细的重现步骤
- 包含相关日志信息

### 提交代码
1. Fork项目
2. 创建功能分支
3. 提交更改
4. 发起Pull Request

### 代码规范
- 遵循Java编码规范
- 添加适当的注释
- 编写单元测试

## 📄 许可证

本项目采用MIT许可证 - 查看 [LICENSE](LICENSE) 文件了解详情。

## 🙏 致谢

感谢所有为这个项目做出贡献的开发者！

## 📞 联系我们

- **项目主页**: [Jshark: JShark是一个功能强大的Java网络数据包捕获和分析工具，专为网络安全分析、网络监控和协议研究而设计。](https://gitee.com/bzhanyiqiua/jshark)
- **问题反馈**:https://gitee.com/bzhanyiqiua/jshark/issues

---

⭐ 如果这个项目对您有帮助，请给我们一个star！