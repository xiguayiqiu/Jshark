package com.Jshark.config.backup;

import com.Jshark.config.RuleConfiguration;
import com.Jshark.RuleEngineThreatDetector;

import java.util.List;

/**
 * 配置备份功能演示类
 */
public class ConfigBackupDemo {
    
    /**
     * 演示基本备份功能
     */
    public static void demoBasicBackup() {
        System.out.println("=== 基本备份功能演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用备份功能
            detector.enableBackup("backups/config", 5);
            
            // 创建测试配置
            RuleConfiguration config = new RuleConfiguration();
            config.setRuleName("测试规则");
            config.setRuleDescription("这是一个测试配置");
            
            // 设置配置
            detector.updateConfiguration(config);
            
            // 创建备份
            String backupPath = detector.createBackup("初始配置备份");
            System.out.println("备份创建成功: " + backupPath);
            
            // 获取备份列表
            List<ConfigBackupManager.BackupInfo> backupList = detector.getBackupList();
            System.out.println("备份列表:");
            for (ConfigBackupManager.BackupInfo backup : backupList) {
                System.out.println("  - " + backup.getFilePath() + " (" + backup.getTimestamp() + ")");
            }
            
            // 获取备份统计
            ConfigBackupManager.BackupStats stats = detector.getBackupStats();
            System.out.println("备份统计: " + stats.getBackupCount() + "/" + stats.getMaxBackupCount());
            
        } catch (Exception e) {
            System.err.println("备份演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 演示备份恢复功能
     */
    public static void demoBackupRestore() {
        System.out.println("\n=== 备份恢复功能演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用备份功能
            detector.enableBackup("backups/config", 5);
            
            // 创建初始配置
            RuleConfiguration initialConfig = new RuleConfiguration();
            initialConfig.setRuleName("初始配置");
            initialConfig.setRuleDescription("这是初始配置");
            detector.updateConfiguration(initialConfig);
            
            // 创建备份
            String backupPath = detector.createBackup("恢复测试备份");
            System.out.println("初始备份创建成功: " + backupPath);
            
            // 修改配置
            RuleConfiguration modifiedConfig = new RuleConfiguration();
            modifiedConfig.setRuleName("修改后的配置");
            modifiedConfig.setRuleDescription("这是修改后的配置");
            detector.updateConfiguration(modifiedConfig);
            
            System.out.println("当前配置名称: " + detector.getConfiguration().getRuleName());
            
            // 从备份恢复
            detector.restoreFromBackup(backupPath);
            
            System.out.println("恢复后配置名称: " + detector.getConfiguration().getRuleName());
            
        } catch (Exception e) {
            System.err.println("备份恢复演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 演示自动备份功能
     */
    public static void demoAutoBackup() {
        System.out.println("\n=== 自动备份功能演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用备份功能
            detector.enableBackup("backups/config", 3);
            
            // 创建多个配置并自动备份
            for (int i = 1; i <= 5; i++) {
                RuleConfiguration config = new RuleConfiguration();
                config.setRuleName("配置版本 " + i);
                config.setRuleDescription("这是第 " + i + " 个配置版本");
                
                detector.updateConfiguration(config);
                
                // 自动备份
                String backupPath = detector.autoBackup();
                System.out.println("自动备份 " + i + ": " + backupPath);
                
                Thread.sleep(1000); // 模拟时间间隔
            }
            
            // 显示备份列表
            List<ConfigBackupManager.BackupInfo> backupList = detector.getBackupList();
            System.out.println("最终备份列表 (最多保留3个):");
            for (ConfigBackupManager.BackupInfo backup : backupList) {
                System.out.println("  - " + backup.getFilePath() + " (" + backup.getTimestamp() + ")");
            }
            
        } catch (Exception e) {
            System.err.println("自动备份演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 演示安全更新配置功能
     */
    public static void demoSecureUpdateWithBackup() {
        System.out.println("\n=== 安全更新配置功能演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用备份功能
            detector.enableBackup("backups/config", 5);
            
            // 创建初始配置
            RuleConfiguration initialConfig = new RuleConfiguration();
            initialConfig.setRuleName("初始配置");
            detector.updateConfiguration(initialConfig);
            
            // 安全更新配置并创建备份
            RuleConfiguration newConfig = new RuleConfiguration();
            newConfig.setRuleName("更新后的配置");
            
            detector.updateConfigurationWithBackup(newConfig, false, "配置更新演示");
            
            System.out.println("配置已安全更新，并创建了前后备份");
            
            // 显示备份状态报告
            String statusReport = detector.getBackupStatusReport();
            System.out.println("备份状态报告:");
            System.out.println(statusReport);
            
        } catch (Exception e) {
            System.err.println("安全更新演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 演示备份管理功能
     */
    public static void demoBackupManagement() {
        System.out.println("\n=== 备份管理功能演示 ===");
        
        try {
            // 创建规则引擎检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector();
            
            // 启用备份功能
            detector.enableBackup("backups/config", 3);
            
            // 创建多个备份
            for (int i = 1; i <= 3; i++) {
                RuleConfiguration config = new RuleConfiguration();
                config.setRuleName("备份测试 " + i);
                detector.updateConfiguration(config);
                
                String backupPath = detector.createBackup("测试备份 " + i);
                System.out.println("创建备份 " + i + ": " + backupPath);
            }
            
            // 验证备份文件
            List<ConfigBackupManager.BackupInfo> backupList = detector.getBackupList();
            if (!backupList.isEmpty()) {
                String firstBackup = backupList.get(0).getFilePath();
                boolean isValid = detector.isValidBackupFile(firstBackup);
                System.out.println("备份文件验证结果: " + (isValid ? "有效" : "无效"));
            }
            
            // 删除备份
            if (!backupList.isEmpty()) {
                String backupToDelete = backupList.get(0).getFilePath();
                boolean deleted = detector.deleteBackup(backupToDelete);
                System.out.println("删除备份结果: " + (deleted ? "成功" : "失败"));
            }
            
            // 显示最终备份列表
            List<ConfigBackupManager.BackupInfo> finalBackupList = detector.getBackupList();
            System.out.println("最终备份数量: " + finalBackupList.size());
            
        } catch (Exception e) {
            System.err.println("备份管理演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 主方法 - 运行所有演示
     */
    public static void main(String[] args) {
        System.out.println("开始配置备份功能演示...\n");
        
        // 运行所有演示
        demoBasicBackup();
        demoBackupRestore();
        demoAutoBackup();
        demoSecureUpdateWithBackup();
        demoBackupManagement();
        
        System.out.println("\n配置备份功能演示完成!");
    }
}