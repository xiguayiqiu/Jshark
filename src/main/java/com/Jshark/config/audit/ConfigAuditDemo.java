package com.Jshark.config.audit;

import com.Jshark.config.RuleConfiguration;
import com.Jshark.RuleEngineThreatDetector;

import java.util.List;

/**
 * 配置审计功能演示类
 */
public class ConfigAuditDemo {
    
    /**
     * 演示基本审计功能
     */
    public static void demoBasicAudit() {
        System.out.println("=== 基本审计功能演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用审计功能
            detector.enableAudit("audit/logs", 7);
            
            // 创建测试配置
            RuleConfiguration config = new RuleConfiguration();
            config.setRuleName("测试规则");
            config.setRuleDescription("这是一个测试配置");
            
            // 设置配置（会触发配置验证审计）
            detector.updateConfiguration(config);
            
            // 获取审计统计
            ConfigAuditManager.AuditStats stats = detector.getAuditStats();
            System.out.println("审计统计: " + stats.getTotalRecords() + " 条记录");
            System.out.println("成功率: " + String.format("%.2f%%", stats.getSuccessRate()));
            
            // 生成审计报告
            String auditReport = detector.generateAuditReport();
            System.out.println("审计报告:");
            System.out.println(auditReport);
            
        } catch (Exception e) {
            System.err.println("审计演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 演示配置变更审计
     */
    public static void demoConfigChangeAudit() {
        System.out.println("\n=== 配置变更审计演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用审计功能
            detector.enableAudit("audit/logs", 7);
            
            // 创建初始配置
            RuleConfiguration initialConfig = new RuleConfiguration();
            initialConfig.setRuleName("初始配置");
            detector.updateConfiguration(initialConfig);
            
            // 修改配置
            RuleConfiguration modifiedConfig = new RuleConfiguration();
            modifiedConfig.setRuleName("修改后的配置");
            detector.updateConfiguration(modifiedConfig);
            
            // 获取今天的审计记录
            String today = java.time.LocalDate.now().toString();
            List<ConfigAuditManager.AuditRecord> records = detector.getAuditRecords(today);
            
            System.out.println("今天的审计记录 (" + records.size() + " 条):");
            for (ConfigAuditManager.AuditRecord record : records) {
                System.out.println("  - " + record.getOperation() + " - " + record.getTimestamp() + " - " + 
                                 (record.isSuccess() ? "成功" : "失败"));
            }
            
        } catch (Exception e) {
            System.err.println("配置变更审计演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 演示配置加密审计
     */
    public static void demoConfigEncryptionAudit() {
        System.out.println("\n=== 配置加密审计演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用审计功能
            detector.enableAudit("audit/logs", 7);
            
            // 创建测试配置
            RuleConfiguration config = new RuleConfiguration();
            config.setRuleName("加密测试配置");
            detector.updateConfiguration(config);
            
            // 启用加密功能
            detector.loadEncryptionManagerFromBase64Key("test-base64-key-1234567890123456");
            
            // 加密配置
            detector.encryptConfiguration();
            
            // 解密配置
            detector.decryptConfiguration();
            
            // 搜索加密相关的审计记录
            List<ConfigAuditManager.AuditRecord> encryptionRecords = 
                detector.searchAuditRecords("CONFIG_ENCRYPTION", null, true, 10);
            
            System.out.println("加密相关审计记录 (" + encryptionRecords.size() + " 条):");
            for (ConfigAuditManager.AuditRecord record : encryptionRecords) {
                System.out.println("  - " + record.getOperation() + " - " + record.getDetails());
            }
            
        } catch (Exception e) {
            System.err.println("配置加密审计演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 演示配置备份审计
     */
    public static void demoConfigBackupAudit() {
        System.out.println("\n=== 配置备份审计演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用审计和备份功能
            detector.enableAudit("audit/logs", 7);
            detector.enableBackup("backups/config", 3);
            
            // 创建测试配置
            RuleConfiguration config = new RuleConfiguration();
            config.setRuleName("备份测试配置");
            detector.updateConfiguration(config);
            
            // 创建备份
            detector.createBackup("测试备份");
            
            // 自动备份
            detector.autoBackup();
            
            // 搜索备份相关的审计记录
            List<ConfigAuditManager.AuditRecord> backupRecords = 
                detector.searchAuditRecords("CONFIG_BACKUP", null, true, 10);
            
            System.out.println("备份相关审计记录 (" + backupRecords.size() + " 条):");
            for (ConfigAuditManager.AuditRecord record : backupRecords) {
                System.out.println("  - " + record.getOperation() + " - " + record.getDetails());
            }
            
        } catch (Exception e) {
            System.err.println("配置备份审计演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 演示审计搜索功能
     */
    public static void demoAuditSearch() {
        System.out.println("\n=== 审计搜索功能演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用审计功能
            detector.enableAudit("audit/logs", 7);
            
            // 创建多个配置操作
            for (int i = 1; i <= 3; i++) {
                RuleConfiguration config = new RuleConfiguration();
                config.setRuleName("搜索测试 " + i);
                detector.updateConfiguration(config);
            }
            
            // 搜索成功的配置验证操作
            List<ConfigAuditManager.AuditRecord> successRecords = 
                detector.searchAuditRecords("CONFIG_VALIDATION", null, true, 5);
            
            System.out.println("成功的配置验证记录 (" + successRecords.size() + " 条):");
            for (ConfigAuditManager.AuditRecord record : successRecords) {
                System.out.println("  - " + record.getTimestamp() + " - " + record.getDetails());
            }
            
            // 搜索所有系统用户的操作
            List<ConfigAuditManager.AuditRecord> systemRecords = 
                detector.searchAuditRecords(null, "system", true, 10);
            
            System.out.println("系统用户的操作记录 (" + systemRecords.size() + " 条):");
            
        } catch (Exception e) {
            System.err.println("审计搜索演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 演示审计状态报告
     */
    public static void demoAuditStatusReport() {
        System.out.println("\n=== 审计状态报告演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用审计功能
            detector.enableAudit("audit/logs", 7);
            
            // 执行一些操作来生成审计记录
            for (int i = 1; i <= 5; i++) {
                RuleConfiguration config = new RuleConfiguration();
                config.setRuleName("状态报告测试 " + i);
                detector.updateConfiguration(config);
            }
            
            // 获取审计状态报告
            String statusReport = detector.getAuditStatusReport();
            System.out.println("审计状态报告:");
            System.out.println(statusReport);
            
        } catch (Exception e) {
            System.err.println("审计状态报告演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 主方法 - 运行所有演示
     */
    public static void main(String[] args) {
        System.out.println("开始配置审计功能演示...\n");
        
        // 运行所有演示
        demoBasicAudit();
        demoConfigChangeAudit();
        demoConfigEncryptionAudit();
        demoConfigBackupAudit();
        demoAuditSearch();
        demoAuditStatusReport();
        
        System.out.println("\n配置审计功能演示完成!");
    }
}