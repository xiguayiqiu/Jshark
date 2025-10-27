package com.Jshark.config.template;

import java.io.File;

/**
 * 配置模板使用示例
 * 
 * <p>演示如何使用配置模板管理器生成不同场景的配置文件。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigTemplateExample {
    
    public static void main(String[] args) {
        System.out.println("=== 配置模板使用示例 ===\n");
        
        // 示例1: 生成单个模板
        generateSingleTemplate();
        
        // 示例2: 批量生成所有模板
        generateAllTemplates();
        
        // 示例3: 显示可用模板类型
        showAvailableTemplates();
        
        System.out.println("\n=== 配置模板示例完成 ===");
    }
    
    /**
     * 示例1: 生成单个模板
     */
    private static void generateSingleTemplate() {
        System.out.println("--- 示例1: 生成单个模板 ---");
        
        // 创建模板输出目录
        String outputDir = "config/templates";
        File dir = new File(outputDir);
        if (!dir.exists()) {
            dir.mkdirs();
        }
        
        // 生成生产环境模板
        ConfigTemplateManager.TemplateType templateType = ConfigTemplateManager.TemplateType.PRODUCTION;
        String outputPath = outputDir + File.separator + "production_config.yaml";
        
        boolean success = ConfigTemplateManager.generateTemplate(templateType, outputPath);
        
        if (success) {
            System.out.println("✓ 模板生成成功: " + outputPath);
            System.out.println("  模板类型: " + templateType);
            System.out.println("  模板描述: " + ConfigTemplateManager.getTemplateDescription(templateType));
        } else {
            System.out.println("✗ 模板生成失败: " + outputPath);
        }
    }
    
    /**
     * 示例2: 批量生成所有模板
     */
    private static void generateAllTemplates() {
        System.out.println("\n--- 示例2: 批量生成所有模板 ---");
        
        // 创建模板输出目录
        String outputDir = "config/templates";
        File dir = new File(outputDir);
        if (!dir.exists()) {
            dir.mkdirs();
        }
        
        // 批量生成所有模板
        int successCount = ConfigTemplateManager.generateAllTemplates(outputDir);
        
        System.out.println("✓ 批量生成完成");
        System.out.println("  成功生成模板数量: " + successCount + "/" + ConfigTemplateManager.getAvailableTemplateTypes().length);
        System.out.println("  输出目录: " + outputDir);
        
        // 显示生成的模板文件
        File[] templateFiles = dir.listFiles((d, name) -> name.endsWith(".yaml"));
        if (templateFiles != null && templateFiles.length > 0) {
            System.out.println("  生成的模板文件:");
            for (File file : templateFiles) {
                System.out.println("    - " + file.getName());
            }
        }
    }
    
    /**
     * 示例3: 显示可用模板类型
     */
    private static void showAvailableTemplates() {
        System.out.println("\n--- 示例3: 可用模板类型 ---");
        
        ConfigTemplateManager.TemplateType[] templateTypes = ConfigTemplateManager.getAvailableTemplateTypes();
        
        System.out.println("可用模板类型 (共" + templateTypes.length + "种):");
        for (ConfigTemplateManager.TemplateType type : templateTypes) {
            String description = ConfigTemplateManager.getTemplateDescription(type);
            System.out.println("  • " + type.name() + " - " + description);
        }
    }
    
    /**
     * 示例4: 根据环境选择模板
     */
    public static ConfigTemplateManager.TemplateType selectTemplateForEnvironment(String environment) {
        switch (environment.toLowerCase()) {
            case "development":
            case "dev":
                return ConfigTemplateManager.TemplateType.DEVELOPMENT;
            case "production":
            case "prod":
                return ConfigTemplateManager.TemplateType.PRODUCTION;
            case "high-performance":
            case "performance":
                return ConfigTemplateManager.TemplateType.HIGH_PERFORMANCE;
            case "high-security":
            case "security":
                return ConfigTemplateManager.TemplateType.HIGH_SECURITY;
            case "small-network":
            case "small":
                return ConfigTemplateManager.TemplateType.SMALL_NETWORK;
            case "large-network":
            case "large":
                return ConfigTemplateManager.TemplateType.LARGE_NETWORK;
            case "cloud":
            case "cloud-environment":
                return ConfigTemplateManager.TemplateType.CLOUD_ENVIRONMENT;
            default:
                return ConfigTemplateManager.TemplateType.DEFAULT;
        }
    }
    
    /**
     * 示例5: 快速生成环境配置
     */
    public static boolean quickGenerateEnvironmentConfig(String environment, String outputPath) {
        ConfigTemplateManager.TemplateType templateType = selectTemplateForEnvironment(environment);
        
        System.out.println("环境: " + environment);
        System.out.println("选择的模板: " + templateType);
        System.out.println("模板描述: " + ConfigTemplateManager.getTemplateDescription(templateType));
        
        return ConfigTemplateManager.generateTemplate(templateType, outputPath);
    }
}