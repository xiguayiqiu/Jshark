package com.Jshark.config.examples;

import com.Jshark.config.RuleConfiguration;
import com.Jshark.config.ConfigPackage;
import com.Jshark.config.validation.ValidationResult;

/**
 * 配置包功能测试
 * 验证配置包的核心功能是否正常工作
 */
public class ConfigPackageTest {
    
    public static void main(String[] args) {
        System.out.println("=== 配置包功能测试 ===");
        
        boolean allTestsPassed = true;
        
        // 测试1: 基本配置加载
        allTestsPassed &= testBasicConfigLoading();
        
        // 测试2: 配置验证
        allTestsPassed &= testConfigValidation();
        
        // 测试3: 配置缓存
        allTestsPassed &= testConfigCaching();
        
        // 测试4: 配置上下文管理
        allTestsPassed &= testConfigContextManagement();
        
        if (allTestsPassed) {
            System.out.println("\n✅ 所有测试通过！配置包功能正常。");
        } else {
            System.out.println("\n❌ 部分测试失败，请检查配置包实现。");
        }
    }
    
    /**
     * 测试1: 基本配置加载
     */
    private static boolean testBasicConfigLoading() {
        System.out.println("\n--- 测试1: 基本配置加载 ---");
        
        try {
            // 初始化配置上下文
            ConfigPackage.initialize("config/threat_detection_rules.yaml");
            System.out.println("✅ 配置上下文初始化成功");
            
            // 获取默认配置
            RuleConfiguration defaultConfig = ConfigPackage.getCurrentConfig();
            if (defaultConfig != null) {
                System.out.println("✅ 默认配置获取成功");
                System.out.println("   端口扫描阈值: " + defaultConfig.getPortScanThreshold());
            } else {
                System.out.println("❌ 默认配置获取失败");
                return false;
            }
            
            // 重新加载配置
            RuleConfiguration reloadedConfig = ConfigPackage.reloadCurrentConfig();
            if (reloadedConfig != null) {
                System.out.println("✅ 配置重新加载成功");
            } else {
                System.out.println("❌ 配置重新加载失败");
                return false;
            }
            
            return true;
            
        } catch (Exception e) {
            System.err.println("❌ 基本配置加载测试失败: " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }
    
    /**
     * 测试2: 配置验证
     */
    private static boolean testConfigValidation() {
        System.out.println("\n--- 测试2: 配置验证 ---");
        
        try {
            // 获取当前配置
            RuleConfiguration config = ConfigPackage.getCurrentConfig();
            
            // 验证有效配置
            ValidationResult validResult = ConfigPackage.validateConfig(config);
            if (validResult.isValid()) {
                System.out.println("✅ 有效配置验证通过");
            } else {
                System.out.println("❌ 有效配置验证失败");
                validResult.getErrors().forEach(System.err::println);
                return false;
            }
            
            // 创建无效配置进行测试
            RuleConfiguration invalidConfig = new RuleConfiguration();
            invalidConfig.setPortScanThreshold(-1); // 设置无效值
            
            ValidationResult invalidResult = ConfigPackage.validateConfig(invalidConfig);
            if (!invalidResult.isValid()) {
                System.out.println("✅ 无效配置验证正确失败");
                System.out.println("   错误信息: " + invalidResult.getErrors().get(0));
            } else {
                System.out.println("❌ 无效配置验证错误，应该失败但通过了");
                return false;
            }
            
            return true;
            
        } catch (Exception e) {
            System.err.println("❌ 配置验证测试失败: " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }
    
    /**
     * 测试3: 配置缓存
     */
    private static boolean testConfigCaching() {
        System.out.println("\n--- 测试3: 配置缓存 ---");
        
        try {
            // 获取缓存统计信息
            var cacheStats = ConfigPackage.getCacheStats();
            if (cacheStats != null && !cacheStats.isEmpty()) {
                System.out.println("✅ 缓存统计信息获取成功");
                cacheStats.forEach((key, value) -> 
                    System.out.println("   " + key + ": " + value)
                );
            } else {
                System.out.println("❌ 缓存统计信息获取失败");
                return false;
            }
            
            // 清除缓存
            ConfigPackage.clearCache();
            System.out.println("✅ 缓存清除成功");
            
            // 再次获取统计信息
            var clearedStats = ConfigPackage.getCacheStats();
            if (clearedStats != null) {
                System.out.println("✅ 缓存清除后统计信息获取成功");
            } else {
                System.out.println("❌ 缓存清除后统计信息获取失败");
                return false;
            }
            
            return true;
            
        } catch (Exception e) {
            System.err.println("❌ 配置缓存测试失败: " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }
    
    /**
     * 测试4: 配置上下文管理
     */
    private static boolean testConfigContextManagement() {
        System.out.println("\n--- 测试4: 配置上下文管理 ---");
        
        try {
            // 销毁配置上下文
            ConfigPackage.destroy();
            System.out.println("✅ 配置上下文销毁成功");
            
            // 重新初始化
            ConfigPackage.initialize("config/threat_detection_rules.yaml");
            System.out.println("✅ 配置上下文重新初始化成功");
            
            // 验证配置仍然可用
            RuleConfiguration config = ConfigPackage.getCurrentConfig();
            if (config != null) {
                System.out.println("✅ 重新初始化后配置获取成功");
            } else {
                System.out.println("❌ 重新初始化后配置获取失败");
                return false;
            }
            
            return true;
            
        } catch (Exception e) {
            System.err.println("❌ 配置上下文管理测试失败: " + e.getMessage());
            e.printStackTrace();
            return false;
        }
    }
}