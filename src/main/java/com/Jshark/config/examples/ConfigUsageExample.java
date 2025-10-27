package com.Jshark.config.examples;

import com.Jshark.config.RuleConfiguration;
import com.Jshark.config.ConfigPackage;
import com.Jshark.config.validation.ValidationResult;
import com.Jshark.config.listener.ConfigListener;

/**
 * 配置包使用示例
 * 演示如何初始化、加载、验证配置，以及使用热重载和监听机制
 */
public class ConfigUsageExample {
    
    public static void main(String[] args) {
        System.out.println("=== 配置包使用示例 ===");
        
        // 示例1: 基本配置加载
        basicConfigLoading();
        
        // 示例2: 配置验证
        configValidation();
        
        // 示例3: 热重载机制
        hotReloadExample();
        
        // 示例4: 监听器使用
        listenerExample();
        
        // 示例5: 高级配置管理
        advancedConfigManagement();
    }
    
    /**
     * 示例1: 基本配置加载
     */
    private static void basicConfigLoading() {
        System.out.println("\n--- 示例1: 基本配置加载 ---");
        
        try {
            // 方法1: 使用默认配置
            RuleConfiguration defaultConfig = ConfigPackage.getCurrentConfig();
            System.out.println("默认配置加载成功");
            System.out.println("端口扫描阈值: " + defaultConfig.getPortScanThreshold());
            
            // 方法2: 从文件加载配置
            RuleConfiguration fileConfig = ConfigPackage.loadConfig("config/threat_detection_rules.yaml");
            System.out.println("文件配置加载成功");
            System.out.println("暴力破解阈值: " + fileConfig.getBruteForceThreshold());
            
            // 方法3: 重新加载当前配置
            ConfigPackage.reloadCurrentConfig();
            System.out.println("配置重新加载成功");
            
        } catch (Exception e) {
            System.err.println("配置加载失败: " + e.getMessage());
        }
    }
    
    /**
     * 示例2: 配置验证
     */
    private static void configValidation() {
        System.out.println("\n--- 示例2: 配置验证 ---");
        
        try {
            RuleConfiguration config = ConfigPackage.getCurrentConfig();
            
            // 验证配置
            ValidationResult result = ConfigPackage.validateConfig(config);
            
            if (result.isValid()) {
                System.out.println("配置验证通过");
            } else {
                System.out.println("配置验证失败，错误信息:");
                result.getErrors().forEach(error -> 
                    System.out.println("  - " + error)
                );
            }
            
            // 测试无效配置
            RuleConfiguration invalidConfig = new RuleConfiguration();
            invalidConfig.setPortScanThreshold(-1); // 无效值
            
            ValidationResult invalidResult = ConfigPackage.validateConfig(invalidConfig);
            System.out.println("无效配置验证结果: " + (invalidResult.isValid() ? "通过" : "失败"));
            
        } catch (Exception e) {
            System.err.println("配置验证失败: " + e.getMessage());
        }
    }
    
    /**
     * 示例3: 热重载机制
     */
    private static void hotReloadExample() {
        System.out.println("\n--- 示例3: 热重载机制 ---");
        
        try {
            // 启动热重载监控
            ConfigPackage.startHotReload("config/threat_detection_rules.yaml", 5000);
            System.out.println("热重载监控已启动");
            
            // 获取当前配置
            RuleConfiguration currentConfig = ConfigPackage.getCurrentConfig();
            System.out.println("当前配置 - 端口扫描阈值: " + currentConfig.getPortScanThreshold());
            
            // 模拟配置文件修改（在实际使用中，用户会手动修改配置文件）
            System.out.println("请手动修改配置文件，观察热重载效果...");
            
            // 等待一段时间让热重载生效
            Thread.sleep(10000);
            
            // 停止热重载
            ConfigPackage.stopHotReload();
            System.out.println("热重载监控已停止");
            
        } catch (Exception e) {
            System.err.println("热重载示例失败: " + e.getMessage());
        }
    }
    
    /**
     * 示例4: 监听器使用
     */
    private static void listenerExample() {
        System.out.println("\n--- 示例4: 监听器使用 ---");
        
        // 创建配置监听器
        ConfigListener listener = new ConfigListener() {
            @Override
            public void onConfigChanged(RuleConfiguration oldConfig, RuleConfiguration newConfig) {
                System.out.println("配置发生变化!");
                System.out.println("旧端口扫描阈值: " + oldConfig.getPortScanThreshold());
                System.out.println("新端口扫描阈值: " + newConfig.getPortScanThreshold());
            }
        };
        
        try {
            // 注册监听器
            ConfigPackage.addConfigListener(listener);
            System.out.println("配置监听器已注册");
            
            // 模拟配置变化
            // 触发配置变化，实际变化由热重载或外部修改文件产生
            ConfigPackage.reloadCurrentConfig();
            
            // 移除监听器
            ConfigPackage.removeConfigListener(listener);
            System.out.println("配置监听器已移除");
            
        } catch (Exception e) {
            System.err.println("监听器示例失败: " + e.getMessage());
        }
    }
    
    /**
     * 示例5: 高级配置管理
     */
    private static void advancedConfigManagement() {
        System.out.println("\n--- 示例5: 高级配置管理 ---");
        
        try {
            // 初始化配置上下文
            ConfigPackage.initialize("config/threat_detection_rules.yaml");
            System.out.println("配置上下文初始化完成");
            
            // 加载多个配置文件
            // 加载主配置（已在 initialize 中加载，此处仅演示用法）
            ConfigPackage.loadConfig("config/threat_detection_rules.yaml");
            ConfigPackage.loadConfig("config/custom_rules.yaml");
            
            System.out.println("主配置加载成功");
            System.out.println("自定义配置加载成功");
            
            // 获取配置统计信息
            System.out.println("缓存配置数量: " + ConfigPackage.getCacheStats().get("cacheSize"));
            System.out.println("缓存命中次数: " + ConfigPackage.getCacheStats().get("hits"));
            
            // 清除缓存
            ConfigPackage.clearCache();
            System.out.println("配置缓存已清除");
            
            // 销毁配置上下文
            ConfigPackage.destroy();
            System.out.println("配置上下文已销毁");
            
        } catch (Exception e) {
            System.err.println("高级配置管理失败: " + e.getMessage());
        }
    }
}