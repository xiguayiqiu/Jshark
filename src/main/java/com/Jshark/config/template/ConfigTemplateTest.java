package com.Jshark.config.template;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Paths;

/**
 * 配置模板功能测试
 * 
 * <p>测试配置模板管理器的各项功能。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigTemplateTest {
    
    public static void main(String[] args) {
        System.out.println("=== 配置模板功能测试 ===\n");
        
        // 测试1: 基本模板生成功能
        testBasicTemplateGeneration();
        
        // 测试2: 批量模板生成功能
        testBatchTemplateGeneration();
        
        // 测试3: 模板内容验证
        testTemplateContentValidation();
        
        // 测试4: 环境适配功能
        testEnvironmentAdaptation();
        
        System.out.println("\n=== 配置模板功能测试完成 ===");
    }
    
    /**
     * 测试1: 基本模板生成功能
     */
    private static void testBasicTemplateGeneration() {
        System.out.println("--- 测试1: 基本模板生成功能 ---");
        
        // 创建测试目录
        String testDir = "test_templates";
        File dir = new File(testDir);
        if (!dir.exists()) {
            dir.mkdirs();
        }
        
        // 测试默认模板生成
        String defaultTemplatePath = testDir + File.separator + "default_test.yaml";
        boolean defaultSuccess = ConfigTemplateManager.generateTemplate(
            ConfigTemplateManager.TemplateType.DEFAULT, defaultTemplatePath);
        
        // 测试高安全性模板生成
        String securityTemplatePath = testDir + File.separator + "security_test.yaml";
        boolean securitySuccess = ConfigTemplateManager.generateTemplate(
            ConfigTemplateManager.TemplateType.HIGH_SECURITY, securityTemplatePath);
        
        // 验证文件是否生成
        boolean defaultFileExists = new File(defaultTemplatePath).exists();
        boolean securityFileExists = new File(securityTemplatePath).exists();
        
        System.out.println("默认模板生成: " + (defaultSuccess && defaultFileExists ? "✓ 成功" : "✗ 失败"));
        System.out.println("安全模板生成: " + (securitySuccess && securityFileExists ? "✓ 成功" : "✗ 失败"));
        
        // 清理测试文件
        if (defaultFileExists) {
            new File(defaultTemplatePath).delete();
        }
        if (securityFileExists) {
            new File(securityTemplatePath).delete();
        }
        
        // 清理测试目录
        if (dir.exists() && dir.listFiles().length == 0) {
            dir.delete();
        }
    }
    
    /**
     * 测试2: 批量模板生成功能
     */
    private static void testBatchTemplateGeneration() {
        System.out.println("\n--- 测试2: 批量模板生成功能 ---");
        
        // 创建批量测试目录
        String batchTestDir = "batch_test_templates";
        File dir = new File(batchTestDir);
        if (!dir.exists()) {
            dir.mkdirs();
        }
        
        // 批量生成所有模板
        int successCount = ConfigTemplateManager.generateAllTemplates(batchTestDir);
        
        // 验证生成的文件数量
        File[] generatedFiles = dir.listFiles((d, name) -> name.endsWith(".yaml"));
        int actualFileCount = generatedFiles != null ? generatedFiles.length : 0;
        
        int expectedFileCount = ConfigTemplateManager.getAvailableTemplateTypes().length;
        
        System.out.println("期望生成模板数量: " + expectedFileCount);
        System.out.println("实际生成模板数量: " + actualFileCount);
        System.out.println("批量生成结果: " + (successCount == expectedFileCount && actualFileCount == expectedFileCount ? "✓ 成功" : "✗ 失败"));
        
        // 显示生成的模板文件
        if (generatedFiles != null && generatedFiles.length > 0) {
            System.out.println("生成的模板文件:");
            for (File file : generatedFiles) {
                System.out.println("  • " + file.getName());
            }
        }
        
        // 清理测试目录
        if (dir.exists()) {
            for (File file : dir.listFiles()) {
                file.delete();
            }
            dir.delete();
        }
    }
    
    /**
     * 测试3: 模板内容验证
     */
    private static void testTemplateContentValidation() {
        System.out.println("\n--- 测试3: 模板内容验证 ---");
        
        // 创建内容验证目录
        String contentTestDir = "content_test";
        File dir = new File(contentTestDir);
        if (!dir.exists()) {
            dir.mkdirs();
        }
        
        // 生成开发环境模板
        String devTemplatePath = contentTestDir + File.separator + "dev_template.yaml";
        boolean generationSuccess = ConfigTemplateManager.generateTemplate(
            ConfigTemplateManager.TemplateType.DEVELOPMENT, devTemplatePath);
        
        if (!generationSuccess) {
            System.out.println("✗ 模板生成失败，跳过内容验证");
            return;
        }
        
        try {
            // 读取模板内容
            String content = new String(Files.readAllBytes(Paths.get(devTemplatePath)));
            
            // 验证关键配置项是否存在
            boolean hasPortScanThreshold = content.contains("portScanThreshold");
            boolean hasBruteForceThreshold = content.contains("bruteForceThreshold");
            boolean hasCustomRules = content.contains("customRules");
            boolean hasTemplateType = content.contains("templateType");
            
            System.out.println("端口扫描阈值配置: " + (hasPortScanThreshold ? "✓ 存在" : "✗ 缺失"));
            System.out.println("暴力破解阈值配置: " + (hasBruteForceThreshold ? "✓ 存在" : "✗ 缺失"));
            System.out.println("自定义规则配置: " + (hasCustomRules ? "✓ 存在" : "✗ 缺失"));
            System.out.println("模板类型标识: " + (hasTemplateType ? "✓ 存在" : "✗ 缺失"));
            
            // 验证模板类型是否正确
            boolean hasCorrectTemplateType = content.contains("templateType: \"DEVELOPMENT\"");
            System.out.println("模板类型正确性: " + (hasCorrectTemplateType ? "✓ 正确" : "✗ 错误"));
            
            // 验证YAML格式基本正确性
            boolean hasValidYamlStructure = content.contains("portScanThreshold:") && 
                                           content.contains("bruteForceThreshold:") &&
                                           content.contains("customRules:");
            System.out.println("YAML格式结构: " + (hasValidYamlStructure ? "✓ 有效" : "✗ 无效"));
            
        } catch (Exception e) {
            System.out.println("✗ 模板内容读取失败: " + e.getMessage());
        }
        
        // 清理测试文件
        if (new File(devTemplatePath).exists()) {
            new File(devTemplatePath).delete();
        }
        if (dir.exists() && dir.listFiles().length == 0) {
            dir.delete();
        }
    }
    
    /**
     * 测试4: 环境适配功能
     */
    private static void testEnvironmentAdaptation() {
        System.out.println("\n--- 测试4: 环境适配功能 ---");
        
        // 测试环境适配功能
        String[] testEnvironments = {
            "development", "dev",
            "production", "prod", 
            "high-performance", "performance",
            "high-security", "security",
            "small-network", "small",
            "large-network", "large", 
            "cloud", "cloud-environment",
            "unknown"
        };
        
        System.out.println("环境适配测试结果:");
        for (String env : testEnvironments) {
            ConfigTemplateManager.TemplateType templateType = 
                ConfigTemplateExample.selectTemplateForEnvironment(env);
            
            String result = templateType != null ? "✓" : "✗";
            System.out.println("  " + result + " " + env + " -> " + templateType);
        }
        
        // 测试快速生成功能
        String quickTestDir = "quick_test";
        File dir = new File(quickTestDir);
        if (!dir.exists()) {
            dir.mkdirs();
        }
        
        String quickOutputPath = quickTestDir + File.separator + "quick_production.yaml";
        boolean quickSuccess = ConfigTemplateExample.quickGenerateEnvironmentConfig("production", quickOutputPath);
        
        System.out.println("快速生成功能: " + (quickSuccess ? "✓ 成功" : "✗ 失败"));
        
        // 清理测试文件
        if (new File(quickOutputPath).exists()) {
            new File(quickOutputPath).delete();
        }
        if (dir.exists() && dir.listFiles().length == 0) {
            dir.delete();
        }
    }
    
    /**
     * 测试5: 模板管理器功能完整性
     */
    public static void testTemplateManagerCompleteness() {
        System.out.println("\n--- 测试5: 模板管理器功能完整性 ---");
        
        // 测试可用模板类型获取
        ConfigTemplateManager.TemplateType[] availableTypes = ConfigTemplateManager.getAvailableTemplateTypes();
        System.out.println("可用模板类型数量: " + availableTypes.length + " (期望: 8)");
        
        // 测试模板描述获取
        boolean allDescriptionsValid = true;
        for (ConfigTemplateManager.TemplateType type : availableTypes) {
            String description = ConfigTemplateManager.getTemplateDescription(type);
            if (description == null || description.isEmpty() || description.equals("未知模板类型")) {
                allDescriptionsValid = false;
                break;
            }
        }
        System.out.println("模板描述完整性: " + (allDescriptionsValid ? "✓ 完整" : "✗ 不完整"));
        
        // 测试模板类型覆盖
        boolean hasDefault = false, hasPerformance = false, hasSecurity = false;
        for (ConfigTemplateManager.TemplateType type : availableTypes) {
            switch (type) {
                case DEFAULT: hasDefault = true; break;
                case HIGH_PERFORMANCE: hasPerformance = true; break;
                case HIGH_SECURITY: hasSecurity = true; break;
            }
        }
        
        System.out.println("默认模板类型: " + (hasDefault ? "✓ 存在" : "✗ 缺失"));
        System.out.println("高性能模板类型: " + (hasPerformance ? "✓ 存在" : "✗ 缺失"));
        System.out.println("高安全性模板类型: " + (hasSecurity ? "✓ 存在" : "✗ 缺失"));
    }
}