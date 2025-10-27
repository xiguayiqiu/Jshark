package com.Jshark.config.template;

import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.logging.Logger;

/**
 * 配置模板管理器
 * 
 * <p>提供多种预设配置模板，支持快速生成适用于不同场景的配置文件。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigTemplateManager {
    
    private static final Logger logger = Logger.getLogger(ConfigTemplateManager.class.getName());
    
    /**
     * 配置模板类型枚举
     */
    public enum TemplateType {
        /** 默认模板 - 平衡性能和检测能力 */
        DEFAULT,
        /** 高性能模板 - 优化性能，适合高流量环境 */
        HIGH_PERFORMANCE,
        /** 高安全性模板 - 增强检测，适合安全要求高的环境 */
        HIGH_SECURITY,
        /** 开发环境模板 - 宽松设置，适合开发和测试 */
        DEVELOPMENT,
        /** 生产环境模板 - 严格设置，适合生产环境 */
        PRODUCTION,
        /** 小型网络模板 - 适合小型网络环境 */
        SMALL_NETWORK,
        /** 大型网络模板 - 适合大型网络环境 */
        LARGE_NETWORK,
        /** 云环境模板 - 适合云环境部署 */
        CLOUD_ENVIRONMENT
    }
    
    /**
     * 生成配置模板
     * 
     * @param templateType 模板类型
     * @param outputPath 输出文件路径
     * @return 是否生成成功
     */
    public static boolean generateTemplate(TemplateType templateType, String outputPath) {
        try {
            String templateContent = getTemplateContent(templateType);
            
            // 确保输出目录存在
            Path outputDir = Paths.get(outputPath).getParent();
            if (outputDir != null && !Files.exists(outputDir)) {
                Files.createDirectories(outputDir);
            }
            
            // 写入文件
            try (FileWriter writer = new FileWriter(outputPath)) {
                writer.write(templateContent);
            }
            
            logger.info("配置模板生成成功: " + outputPath + " (类型: " + templateType + ")");
            return true;
            
        } catch (IOException e) {
            logger.severe("配置模板生成失败: " + e.getMessage());
            return false;
        }
    }
    
    /**
     * 获取模板内容
     * 
     * @param templateType 模板类型
     * @return 模板内容
     */
    private static String getTemplateContent(TemplateType templateType) {
        switch (templateType) {
            case DEFAULT:
                return generateDefaultTemplate();
            case HIGH_PERFORMANCE:
                return generateHighPerformanceTemplate();
            case HIGH_SECURITY:
                return generateHighSecurityTemplate();
            case DEVELOPMENT:
                return generateDevelopmentTemplate();
            case PRODUCTION:
                return generateProductionTemplate();
            case SMALL_NETWORK:
                return generateSmallNetworkTemplate();
            case LARGE_NETWORK:
                return generateLargeNetworkTemplate();
            case CLOUD_ENVIRONMENT:
                return generateCloudEnvironmentTemplate();
            default:
                return generateDefaultTemplate();
        }
    }
    
    /**
     * 生成默认模板
     */
    private static String generateDefaultTemplate() {
        return "# ===============================================\n" +
               "# Jshark 默认配置模板\n" +
               "# 模板类型: 默认 (平衡性能和检测能力)\n" +
               "# ===============================================\n" +
               "\n" +
               "# 基本检测阈值配置\n" +
               "portScanThreshold: 15\n" +
               "bruteForceThreshold: 8\n" +
               "ddosThreshold: 150\n" +
               "timeWindowMs: 60000\n" +
               "dnsPacketThreshold: 30\n" +
               "dnsResponseSizeThreshold: 2000\n" +
               "largePacketSizeThreshold: 3000\n" +
               "dataTransferThreshold: 500000\n" +
               "encryptedPacketThreshold: 10\n" +
               "\n" +
               "# 检测规则开关配置\n" +
               "enablePortScanDetection: true\n" +
               "enableBruteForceDetection: true\n" +
               "enableDDoSDetection: true\n" +
               "enableReflectionDetection: true\n" +
               "enableInjectionDetection: true\n" +
               "enableDataTheftDetection: true\n" +
               "enableRansomwareDetection: true\n" +
               "\n" +
               "# 高级检测配置\n" +
               "useAdvancedDetection: true\n" +
               "hybridMode: true\n" +
               "mlClassifierType: \"J48\"\n" +
               "\n" +
               "# 自定义规则配置\n" +
               "customRules:\n" +
               "  - name: \"SQL注入尝试检测\"\n" +
               "    pattern: \"(?i)(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE).*\\\\bFROM\\\\b.*(?i)(WHERE|ORDER BY|GROUP BY|HAVING|UNION)\"\n" +
               "    severity: \"high\"\n" +
               "    description: \"检测常见的SQL注入攻击模式\"\n" +
               "    category: \"injection\"\n" +
               "\n" +
               "# 配置元数据\n" +
               "configVersion: \"2.0\"\n" +
               "configDescription: \"Jshark默认配置模板\"\n" +
               "templateType: \"DEFAULT\"\n";
    }
    
    /**
     * 生成高性能模板
     */
    private static String generateHighPerformanceTemplate() {
        return "# ===============================================\n" +
               "# Jshark 高性能配置模板\n" +
               "# 模板类型: 高性能 (优化性能，适合高流量环境)\n" +
               "# ===============================================\n" +
               "\n" +
               "# 基本检测阈值配置 (优化性能)\n" +
               "portScanThreshold: 20\n" +
               "bruteForceThreshold: 12\n" +
               "ddosThreshold: 200\n" +
               "timeWindowMs: 30000\n" +
               "dnsPacketThreshold: 50\n" +
               "dnsResponseSizeThreshold: 2500\n" +
               "largePacketSizeThreshold: 4000\n" +
               "dataTransferThreshold: 1000000\n" +
               "encryptedPacketThreshold: 15\n" +
               "\n" +
               "# 检测规则开关配置 (禁用部分检测以提升性能)\n" +
               "enablePortScanDetection: true\n" +
               "enableBruteForceDetection: true\n" +
               "enableDDoSDetection: true\n" +
               "enableReflectionDetection: false\n" +
               "enableInjectionDetection: false\n" +
               "enableDataTheftDetection: false\n" +
               "enableRansomwareDetection: false\n" +
               "\n" +
               "# 高级检测配置\n" +
               "useAdvancedDetection: false\n" +
               "hybridMode: false\n" +
               "mlClassifierType: \"Simple\"\n" +
               "\n" +
               "# 自定义规则配置 (简化规则)\n" +
               "customRules:\n" +
               "  - name: \"基本SQL注入检测\"\n" +
               "    pattern: \"(?i)(SELECT|INSERT|UPDATE|DELETE).*FROM\"\n" +
               "    severity: \"high\"\n" +
               "    description: \"检测基本SQL注入模式\"\n" +
               "    category: \"injection\"\n" +
               "\n" +
               "# 配置元数据\n" +
               "configVersion: \"2.0\"\n" +
               "configDescription: \"Jshark高性能配置模板\"\n" +
               "templateType: \"HIGH_PERFORMANCE\"\n";
    }
    
    /**
     * 生成高安全性模板
     */
    private static String generateHighSecurityTemplate() {
        return "# ===============================================\n" +
               "# Jshark 高安全性配置模板\n" +
               "# 模板类型: 高安全性 (增强检测，适合安全要求高的环境)\n" +
               "# ===============================================\n" +
               "\n" +
               "# 基本检测阈值配置 (严格设置)\n" +
               "portScanThreshold: 5\n" +
               "bruteForceThreshold: 3\n" +
               "ddosThreshold: 50\n" +
               "timeWindowMs: 120000\n" +
               "dnsPacketThreshold: 15\n" +
               "dnsResponseSizeThreshold: 1000\n" +
               "largePacketSizeThreshold: 1500\n" +
               "dataTransferThreshold: 100000\n" +
               "encryptedPacketThreshold: 5\n" +
               "\n" +
               "# 检测规则开关配置 (启用所有检测)\n" +
               "enablePortScanDetection: true\n" +
               "enableBruteForceDetection: true\n" +
               "enableDDoSDetection: true\n" +
               "enableReflectionDetection: true\n" +
               "enableInjectionDetection: true\n" +
               "enableDataTheftDetection: true\n" +
               "enableRansomwareDetection: true\n" +
               "\n" +
               "# 高级检测配置\n" +
               "useAdvancedDetection: true\n" +
               "hybridMode: true\n" +
               "mlClassifierType: \"RandomForest\"\n" +
               "\n" +
               "# 自定义规则配置 (详细规则)\n" +
               "customRules:\n" +
               "  - name: \"SQL注入尝试检测\"\n" +
               "    pattern: \"(?i)(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE).*\\\\bFROM\\\\b.*(?i)(WHERE|ORDER BY|GROUP BY|HAVING|UNION)\"\n" +
               "    severity: \"high\"\n" +
               "    description: \"检测常见的SQL注入攻击模式\"\n" +
               "    category: \"injection\"\n" +
               "  - name: \"XSS攻击尝试检测\"\n" +
               "    pattern: \"(?i)<script.*?>.*?</script>|javascript:|onerror=|onload=|onclick=\"\n" +
               "    severity: \"high\"\n" +
               "    description: \"检测跨站脚本攻击模式\"\n" +
               "    category: \"injection\"\n" +
               "  - name: \"命令注入尝试检测\"\n" +
               "    pattern: \"(?i)(\\\\|\\\\||\\\\&\\\\&|;|\\\\x0a|\\\\x0d|\\\\$\\\\\\(\\\\{|\\\\{)).*(cat|ls|whoami|wget|curl|grep|awk|cut)\"\n" +
               "    severity: \"critical\"\n" +
               "    description: \"检测命令注入攻击模式\"\n" +
               "    category: \"injection\"\n" +
               "\n" +
               "# 配置元数据\n" +
               "configVersion: \"2.0\"\n" +
               "configDescription: \"Jshark高安全性配置模板\"\n" +
               "templateType: \"HIGH_SECURITY\"\n";
    }
    
    /**
     * 生成开发环境模板
     */
    private static String generateDevelopmentTemplate() {
        return "# ===============================================\n" +
               "# Jshark 开发环境配置模板\n" +
               "# 模板类型: 开发环境 (宽松设置，适合开发和测试)\n" +
               "# ===============================================\n" +
               "\n" +
               "# 基本检测阈值配置 (宽松设置)\n" +
               "portScanThreshold: 30\n" +
               "bruteForceThreshold: 20\n" +
               "ddosThreshold: 300\n" +
               "timeWindowMs: 30000\n" +
               "dnsPacketThreshold: 100\n" +
               "dnsResponseSizeThreshold: 5000\n" +
               "largePacketSizeThreshold: 8000\n" +
               "dataTransferThreshold: 2000000\n" +
               "encryptedPacketThreshold: 25\n" +
               "\n" +
               "# 检测规则开关配置 (仅启用基本检测)\n" +
               "enablePortScanDetection: true\n" +
               "enableBruteForceDetection: true\n" +
               "enableDDoSDetection: true\n" +
               "enableReflectionDetection: false\n" +
               "enableInjectionDetection: false\n" +
               "enableDataTheftDetection: false\n" +
               "enableRansomwareDetection: false\n" +
               "\n" +
               "# 高级检测配置\n" +
               "useAdvancedDetection: false\n" +
               "hybridMode: false\n" +
               "mlClassifierType: \"Simple\"\n" +
               "\n" +
               "# 自定义规则配置 (无自定义规则)\n" +
               "customRules: []\n" +
               "\n" +
               "# 配置元数据\n" +
               "configVersion: \"2.0\"\n" +
               "configDescription: \"Jshark开发环境配置模板\"\n" +
               "templateType: \"DEVELOPMENT\"\n";
    }
    
    /**
     * 生成生产环境模板
     */
    private static String generateProductionTemplate() {
        return "# ===============================================\n" +
               "# Jshark 生产环境配置模板\n" +
               "# 模板类型: 生产环境 (严格设置，适合生产环境)\n" +
               "# ===============================================\n" +
               "\n" +
               "# 基本检测阈值配置 (平衡设置)\n" +
               "portScanThreshold: 10\n" +
               "bruteForceThreshold: 6\n" +
               "ddosThreshold: 100\n" +
               "timeWindowMs: 90000\n" +
               "dnsPacketThreshold: 25\n" +
               "dnsResponseSizeThreshold: 1500\n" +
               "largePacketSizeThreshold: 2000\n" +
               "dataTransferThreshold: 300000\n" +
               "encryptedPacketThreshold: 8\n" +
               "\n" +
               "# 检测规则开关配置 (启用关键检测)\n" +
               "enablePortScanDetection: true\n" +
               "enableBruteForceDetection: true\n" +
               "enableDDoSDetection: true\n" +
               "enableReflectionDetection: true\n" +
               "enableInjectionDetection: true\n" +
               "enableDataTheftDetection: true\n" +
               "enableRansomwareDetection: true\n" +
               "\n" +
               "# 高级检测配置\n" +
               "useAdvancedDetection: true\n" +
               "hybridMode: true\n" +
               "mlClassifierType: \"J48\"\n" +
               "\n" +
               "# 自定义规则配置 (生产环境规则)\n" +
               "customRules:\n" +
               "  - name: \"生产环境SQL注入检测\"\n" +
               "    pattern: \"(?i)(SELECT|INSERT|UPDATE|DELETE).*FROM\"\n" +
               "    severity: \"high\"\n" +
               "    description: \"检测生产环境SQL注入模式\"\n" +
               "    category: \"injection\"\n" +
               "\n" +
               "# 配置元数据\n" +
               "configVersion: \"2.0\"\n" +
               "configDescription: \"Jshark生产环境配置模板\"\n" +
               "templateType: \"PRODUCTION\"\n";
    }
    
    /**
     * 生成小型网络模板
     */
    private static String generateSmallNetworkTemplate() {
        return "# ===============================================\n" +
               "# Jshark 小型网络配置模板\n" +
               "# 模板类型: 小型网络 (适合小型网络环境)\n" +
               "# ===============================================\n" +
               "\n" +
               "# 基本检测阈值配置 (适合小型网络)\n" +
               "portScanThreshold: 8\n" +
               "bruteForceThreshold: 4\n" +
               "ddosThreshold: 80\n" +
               "timeWindowMs: 120000\n" +
               "dnsPacketThreshold: 20\n" +
               "dnsResponseSizeThreshold: 1200\n" +
               "largePacketSizeThreshold: 1800\n" +
               "dataTransferThreshold: 200000\n" +
               "encryptedPacketThreshold: 6\n" +
               "\n" +
               "# 检测规则开关配置 (适合小型网络)\n" +
               "enablePortScanDetection: true\n" +
               "enableBruteForceDetection: true\n" +
               "enableDDoSDetection: true\n" +
               "enableReflectionDetection: false\n" +
               "enableInjectionDetection: true\n" +
               "enableDataTheftDetection: true\n" +
               "enableRansomwareDetection: false\n" +
               "\n" +
               "# 高级检测配置\n" +
               "useAdvancedDetection: false\n" +
               "hybridMode: false\n" +
               "mlClassifierType: \"Simple\"\n" +
               "\n" +
               "# 自定义规则配置 (小型网络规则)\n" +
               "customRules:\n" +
               "  - name: \"小型网络SQL注入检测\"\n" +
               "    pattern: \"(?i)(SELECT|INSERT|UPDATE|DELETE).*FROM\"\n" +
               "    severity: \"high\"\n" +
               "    description: \"检测小型网络SQL注入模式\"\n" +
               "    category: \"injection\"\n" +
               "\n" +
               "# 配置元数据\n" +
               "configVersion: \"2.0\"\n" +
               "configDescription: \"Jshark小型网络配置模板\"\n" +
               "templateType: \"SMALL_NETWORK\"\n";
    }
    
    /**
     * 生成大型网络模板
     */
    private static String generateLargeNetworkTemplate() {
        return "# ===============================================\n" +
               "# Jshark 大型网络配置模板\n" +
               "# 模板类型: 大型网络 (适合大型网络环境)\n" +
               "# ===============================================\n" +
               "\n" +
               "# 基本检测阈值配置 (适合大型网络)\n" +
               "portScanThreshold: 25\n" +
               "bruteForceThreshold: 15\n" +
               "ddosThreshold: 250\n" +
               "timeWindowMs: 45000\n" +
               "dnsPacketThreshold: 75\n" +
               "dnsResponseSizeThreshold: 3500\n" +
               "largePacketSizeThreshold: 6000\n" +
               "dataTransferThreshold: 1500000\n" +
               "encryptedPacketThreshold: 20\n" +
               "\n" +
               "# 检测规则开关配置 (适合大型网络)\n" +
               "enablePortScanDetection: true\n" +
               "enableBruteForceDetection: true\n" +
               "enableDDoSDetection: true\n" +
               "enableReflectionDetection: true\n" +
               "enableInjectionDetection: true\n" +
               "enableDataTheftDetection: true\n" +
               "enableRansomwareDetection: true\n" +
               "\n" +
               "# 高级检测配置\n" +
               "useAdvancedDetection: true\n" +
               "hybridMode: true\n" +
               "mlClassifierType: \"RandomForest\"\n" +
               "\n" +
               "# 自定义规则配置 (大型网络规则)\n" +
               "customRules:\n" +
               "  - name: \"大型网络SQL注入检测\"\n" +
               "    pattern: \"(?i)(SELECT|INSERT|UPDATE|DELETE).*FROM\"\n" +
               "    severity: \"high\"\n" +
               "    description: \"检测大型网络SQL注入模式\"\n" +
               "    category: \"injection\"\n" +
               "\n" +
               "# 配置元数据\n" +
               "configVersion: \"2.0\"\n" +
               "configDescription: \"Jshark大型网络配置模板\"\n" +
               "templateType: \"LARGE_NETWORK\"\n";
    }
    
    /**
     * 生成云环境模板
     */
    private static String generateCloudEnvironmentTemplate() {
        return "# ===============================================\n" +
               "# Jshark 云环境配置模板\n" +
               "# 模板类型: 云环境 (适合云环境部署)\n" +
               "# ===============================================\n" +
               "\n" +
               "# 基本检测阈值配置 (适合云环境)\n" +
               "portScanThreshold: 18\n" +
               "bruteForceThreshold: 10\n" +
               "ddosThreshold: 180\n" +
               "timeWindowMs: 60000\n" +
               "dnsPacketThreshold: 40\n" +
               "dnsResponseSizeThreshold: 2200\n" +
               "largePacketSizeThreshold: 3500\n" +
               "dataTransferThreshold: 800000\n" +
               "encryptedPacketThreshold: 12\n" +
               "\n" +
               "# 检测规则开关配置 (适合云环境)\n" +
               "enablePortScanDetection: true\n" +
               "enableBruteForceDetection: true\n" +
               "enableDDoSDetection: true\n" +
               "enableReflectionDetection: true\n" +
               "enableInjectionDetection: true\n" +
               "enableDataTheftDetection: true\n" +
               "enableRansomwareDetection: true\n" +
               "\n" +
               "# 高级检测配置\n" +
               "useAdvancedDetection: true\n" +
               "hybridMode: true\n" +
               "mlClassifierType: \"J48\"\n" +
               "\n" +
               "# 自定义规则配置 (云环境规则)\n" +
               "customRules:\n" +
               "  - name: \"云环境API滥用检测\"\n" +
               "    pattern: \"(?i)(api|rest|graphql).*(key|token|secret).*(exposed|leaked)\"\n" +
               "    severity: \"high\"\n" +
               "    description: \"检测云环境API密钥泄露\"\n" +
               "    category: \"cloud\"\n" +
               "  - name: \"云存储异常访问\"\n" +
               "    pattern: \"(?i)(s3|bucket|blob|storage).*(public|unauthenticated)\"\n" +
               "    severity: \"medium\"\n" +
               "    description: \"检测云存储公开访问\"\n" +
               "    category: \"cloud\"\n" +
               "\n" +
               "# 配置元数据\n" +
               "configVersion: \"2.0\"\n" +
               "configDescription: \"Jshark云环境配置模板\"\n" +
               "templateType: \"CLOUD_ENVIRONMENT\"\n";
    }
    
    /**
     * 获取所有模板类型列表
     * 
     * @return 模板类型列表
     */
    public static TemplateType[] getAvailableTemplateTypes() {
        return TemplateType.values();
    }
    
    /**
     * 获取模板描述信息
     * 
     * @param templateType 模板类型
     * @return 模板描述
     */
    public static String getTemplateDescription(TemplateType templateType) {
        switch (templateType) {
            case DEFAULT:
                return "平衡性能和检测能力，适合大多数环境";
            case HIGH_PERFORMANCE:
                return "优化性能，适合高流量环境";
            case HIGH_SECURITY:
                return "增强检测，适合安全要求高的环境";
            case DEVELOPMENT:
                return "宽松设置，适合开发和测试";
            case PRODUCTION:
                return "严格设置，适合生产环境";
            case SMALL_NETWORK:
                return "适合小型网络环境";
            case LARGE_NETWORK:
                return "适合大型网络环境";
            case CLOUD_ENVIRONMENT:
                return "适合云环境部署";
            default:
                return "未知模板类型";
        }
    }
    
    /**
     * 批量生成所有模板
     * 
     * @param outputDirectory 输出目录
     * @return 成功生成的模板数量
     */
    public static int generateAllTemplates(String outputDirectory) {
        int successCount = 0;
        
        for (TemplateType templateType : TemplateType.values()) {
            String fileName = templateType.name().toLowerCase() + "_template.yaml";
            String outputPath = outputDirectory + File.separator + fileName;
            
            if (generateTemplate(templateType, outputPath)) {
                successCount++;
            }
        }
        
        return successCount;
    }
}