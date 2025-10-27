# Jshark 配置包使用指南

## 概述

Jshark 配置包提供了一个强大、灵活的配置管理系统，支持 YAML 配置文件加载、验证、热重载和监听机制。本指南将详细介绍如何使用配置包的各种功能。

## 快速开始

### 1. 基本配置加载

```java
import com.Jshark.config.RuleConfiguration;
import com.Jshark.config.ConfigPackage;

// 获取默认配置
RuleConfiguration config = ConfigPackage.getCurrentConfig();

// 从文件加载配置
RuleConfiguration fileConfig = ConfigPackage.loadConfig("config/threat_detection_rules.yaml");

// 重新加载当前配置
RuleConfiguration reloadedConfig = ConfigPackage.reloadCurrentConfig();
```

### 2. 配置验证

```java
import com.Jshark.config.validation.ValidationResult;

// 验证配置
ValidationResult result = ConfigPackage.validateConfig(config);

if (result.isValid()) {
    System.out.println("配置验证通过");
} else {
    result.getErrors().forEach(System.err::println);
}
```

### 3. 热重载机制

```java
// 启动热重载监控（每5秒检查一次）
ConfigPackage.startHotReload("config/threat_detection_rules.yaml", 5000);

// 停止热重载
ConfigPackage.stopHotReload();
```

### 4. 配置监听器

```java
import com.Jshark.config.listener.ConfigListener;

ConfigListener listener = new ConfigListener() {
    @Override
    public void onConfigChanged(RuleConfiguration oldConfig, RuleConfiguration newConfig) {
        System.out.println("配置已更新");
    }
};

// 注册监听器
ConfigPackage.addConfigListener(listener);

// 移除监听器
ConfigPackage.removeConfigListener(listener);
```

## 详细功能说明

### 配置加载器

配置包支持多种配置加载方式：

#### YAML 文件加载
```java
// 从文件加载
RuleConfiguration config = ConfigPackage.loadConfig("config/threat_detection_rules.yaml");

// 从输入流加载
InputStream inputStream = new FileInputStream("config.yaml");
RuleConfiguration config = yamlLoader.loadFromStream(inputStream);

// 从字符串加载
String yamlContent = "portScanThreshold: 20";
RuleConfiguration config = yamlLoader.loadFromString(yamlContent);
```

#### 默认配置
```java
// 获取默认配置实例
RuleConfiguration defaultConfig = RuleConfiguration.getDefaultConfig();
```

### 配置验证

配置包提供完整的验证机制：

#### 基本阈值验证
- 验证端口扫描阈值是否在有效范围内
- 验证暴力破解阈值是否合理
- 验证 DDoS 攻击阈值设置

#### 高级验证规则
- 检测功能配置验证
- 自定义规则格式验证
- 时间窗口设置验证

#### 自定义验证规则
```java
import com.Jshark.config.validation.ValidationRule;

public class CustomValidationRule implements ValidationRule {
    @Override
    public void validate(RuleConfiguration config) throws ValidationException {
        // 自定义验证逻辑
    }
}
```

### 热重载机制

热重载支持两种监控方式：

#### 1. 轮询模式
```java
// 每5秒检查一次配置文件变化
ConfigPackage.startHotReload("config.yaml", 5000);
```

#### 2. 文件系统监控模式
```java
// 使用文件系统监控（需要操作系统支持）
ConfigPackage.startHotReload("config.yaml", 0); // 0表示使用文件系统监控
```

### 配置监听器

监听器机制允许应用程序响应配置变化：

```java
public class MyConfigListener implements ConfigListener {
    @Override
    public void onConfigChanged(RuleConfiguration oldConfig, RuleConfiguration newConfig) {
        // 处理配置变化
        if (newConfig.getPortScanThreshold() != oldConfig.getPortScanThreshold()) {
            updateDetectionRules();
        }
    }
}
```

### 配置缓存

配置包内置智能缓存机制：

```java
// 获取缓存统计信息
Map<String, Object> stats = ConfigPackage.getCacheStats();
System.out.println("缓存大小: " + stats.get("cacheSize"));
System.out.println("命中率: " + stats.get("hitRate"));

// 清除缓存
ConfigPackage.clearCache();
```

## 配置文件格式

### YAML 配置文件示例

```yaml
# 基本阈值配置
portScanThreshold: 15
bruteForceThreshold: 8
ddosThreshold: 150
timeWindowMs: 60000

# 检测规则开关
useAdvancedDetection: true
hybridMode: true

# 高级检测配置
enableMachineLearning: true
enableRuleEngine: true

# 自定义规则列表
customRules:
  - ruleName: "SQL注入检测"
    rulePattern: "(?i)(select|insert|update|delete|drop|union).*from"
    severity: "HIGH"
  - ruleName: "XSS攻击检测"
    rulePattern: "(?i)(<script|javascript:|onload=)"
    severity: "MEDIUM"
```

### 配置属性说明

| 属性 | 类型 | 默认值 | 说明 |
|------|------|--------|------|
| portScanThreshold | int | 15 | 端口扫描检测阈值 |
| bruteForceThreshold | int | 8 | 暴力破解检测阈值 |
| ddosThreshold | int | 150 | DDoS攻击检测阈值 |
| timeWindowMs | long | 60000 | 时间窗口（毫秒） |
| useAdvancedDetection | boolean | true | 是否使用高级检测 |
| hybridMode | boolean | true | 是否使用混合模式 |
| customRules | List<CustomRule> | 空列表 | 自定义规则列表 |

## 最佳实践

### 1. 配置初始化

```java
public class MyApplication {
    private RuleConfiguration config;
    
    public void initialize() {
        // 初始化配置上下文
        ConfigPackage.initialize();
        
        // 加载配置
        config = ConfigPackage.loadConfig("config/my_config.yaml");
        
        // 验证配置
        ValidationResult result = ConfigPackage.validateConfig(config);
        if (!result.isValid()) {
            throw new RuntimeException("配置验证失败");
        }
        
        // 启动热重载
        ConfigPackage.startHotReload("config/my_config.yaml", 10000);
    }
}
```

### 2. 配置变化处理

```java
public class ConfigChangeHandler implements ConfigListener {
    @Override
    public void onConfigChanged(RuleConfiguration oldConfig, RuleConfiguration newConfig) {
        // 检查重要配置变化
        if (newConfig.getPortScanThreshold() != oldConfig.getPortScanThreshold()) {
            logger.info("端口扫描阈值已更新: {} -> {}", 
                oldConfig.getPortScanThreshold(), newConfig.getPortScanThreshold());
            updateDetectionAlgorithms();
        }
        
        // 处理自定义规则变化
        if (!newConfig.getCustomRules().equals(oldConfig.getCustomRules())) {
            reloadCustomRules();
        }
    }
}
```

### 3. 错误处理

```java
try {
    RuleConfiguration config = ConfigPackage.loadConfig("config.yaml");
} catch (ConfigLoadException e) {
    logger.error("配置加载失败，使用默认配置", e);
    config = RuleConfiguration.getDefaultConfig();
}

try {
    ConfigPackage.startHotReload("config.yaml", 5000);
} catch (HotReloadException e) {
    logger.warn("热重载启动失败，配置将不会自动更新", e);
}
```

## 故障排除

### 常见问题

1. **配置文件找不到**
   - 检查文件路径是否正确
   - 确认文件权限
   - 使用绝对路径或相对路径

2. **配置验证失败**
   - 检查 YAML 格式是否正确
   - 验证配置值是否在有效范围内
   - 查看验证错误信息

3. **热重载不工作**
   - 检查文件监控权限
   - 确认轮询间隔设置合理
   - 查看日志文件获取详细信息

### 日志调试

启用详细日志记录：

```java
import java.util.logging.Logger;

private static final Logger logger = Logger.getLogger(MyClass.class.getName());

// 在配置操作前后添加日志
logger.info("开始加载配置: {}", configPath);
RuleConfiguration config = ConfigPackage.loadConfig(configPath);
logger.info("配置加载完成");
```

## API 参考

### ConfigPackage 类

| 方法 | 说明 |
|------|------|
| `initialize()` | 初始化配置上下文 |
| `loadConfig(String path)` | 从文件加载配置 |
| `getCurrentConfig()` | 获取当前配置 |
| `reloadCurrentConfig()` | 重新加载当前配置 |
| `validateConfig(RuleConfiguration)` | 验证配置 |
| `startHotReload(String, long)` | 启动热重载 |
| `stopHotReload()` | 停止热重载 |
| `addConfigListener(ConfigListener)` | 添加配置监听器 |
| `removeConfigListener(ConfigListener)` | 移除配置监听器 |
| `clearCache()` | 清除配置缓存 |
| `getCacheStats()` | 获取缓存统计信息 |
| `destroy()` | 销毁配置上下文 |

### RuleConfiguration 类

提供完整的 getter/setter 方法，支持所有配置属性的访问和修改。

## 总结

Jshark 配置包提供了企业级的配置管理解决方案，支持动态配置更新、验证和监控。通过合理使用配置包的功能，可以显著提高应用程序的灵活性和可维护性。