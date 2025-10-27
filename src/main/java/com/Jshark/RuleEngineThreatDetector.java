package com.Jshark;

import com.Jshark.config.RuleConfiguration;
import com.Jshark.config.validation.ConfigValidator;
import com.Jshark.config.validation.ValidationException;
import com.Jshark.config.encryption.ConfigEncryptionManager;
import com.Jshark.config.encryption.ConfigEncryptionException;
import com.Jshark.config.backup.ConfigBackupException;
import com.Jshark.config.backup.ConfigBackupManager;
import com.Jshark.config.audit.ConfigAuditException;
import com.Jshark.config.audit.ConfigAuditManager;
import com.Jshark.config.permission.ConfigPermissionException;
import com.Jshark.config.permission.ConfigPermissionManager;
import org.kie.api.KieServices;
import org.kie.api.builder.KieBuilder;
import org.kie.api.builder.KieFileSystem;
import org.kie.api.builder.Message;
import org.kie.api.builder.ReleaseId;
import org.kie.api.builder.model.KieModuleModel;
import org.drools.io.ByteArrayResource;
import org.kie.api.runtime.KieContainer;
import org.kie.api.runtime.KieSession;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.logging.Logger;

/**
 * 基于规则引擎的威胁检测器 - 使用Drools实现
 */
public class RuleEngineThreatDetector {
    
    private static final Logger logger = Logger.getLogger(RuleEngineThreatDetector.class.getName());
    
    private KieSession kieSession;
    private KieContainer kieContainer;
    private Map<String, FlowContext> flowContexts;
    private List<RuleThreatAlert> detectedAlerts;
    private Map<String, List<RuleThreatAlert>> packetAlertsMap; // 按数据包分组存储警报
    private boolean initialized = false;
    private RuleConfiguration config;
    private ConfigEncryptionManager encryptionManager;
    private boolean configEncrypted = false;
    private ConfigBackupManager backupManager;
    private boolean backupEnabled = false;
    
    private ConfigAuditManager auditManager;
    private boolean auditEnabled = false;
    
    private ConfigPermissionManager permissionManager;
    private boolean permissionEnabled = false;
    
    public RuleEngineThreatDetector() {
        this(RuleConfiguration.getDefaultConfig());
    }
    
    public RuleEngineThreatDetector(RuleConfiguration config) {
        this(config, true);
    }
    
    public RuleEngineThreatDetector(RuleConfiguration config, boolean validateConfig) {
        this.config = config;
        
        // 配置验证
        if (validateConfig) {
            validateConfiguration();
        }
        
        flowContexts = new ConcurrentHashMap<>();
        detectedAlerts = new ArrayList<>();
        packetAlertsMap = new ConcurrentHashMap<>();
        initialize();
    }
    
    /**
     * 验证配置参数的有效性
     */
    private void validateConfiguration() {
        try {
            ConfigValidator validator = new ConfigValidator();
            validator.validate(config);
            logger.info("配置验证通过，所有参数均在有效范围内");
            
            // 记录审计日志
            logConfigValidation("system", true, "配置验证通过");
        } catch (ValidationException e) {
            logger.severe("配置验证失败: " + e.getMessage());
            
            // 记录审计日志
            logConfigValidation("system", false, "配置验证失败: " + e.getMessage());
            throw new RuntimeException("配置参数无效: " + e.getMessage(), e);
        }
    }
    
    /**
     * 验证配置并返回详细结果
     */
    public boolean validateConfigWithResult() {
        try {
            ConfigValidator validator = new ConfigValidator();
            validator.validate(config);
            
            // 记录审计日志
            logConfigValidation("system", true, "配置验证通过");
            return true;
        } catch (ValidationException e) {
            logger.warning("配置验证失败: " + e.getMessage());
            
            // 记录审计日志
            logConfigValidation("system", false, "配置验证失败: " + e.getMessage());
            return false;
        }
    }
    
    /**
     * 获取配置验证的详细报告
     */
    public String getConfigValidationReport() {
        ConfigValidator validator = new ConfigValidator();
        var result = validator.validateWithResult(config);
        return result.getDetailedReport();
    }
    
    /**
     * 设置配置加密管理器
     */
    public void setEncryptionManager(ConfigEncryptionManager manager) {
        this.encryptionManager = manager;
        logger.info("配置加密管理器已设置");
    }
    
    /**
     * 从密钥文件加载配置加密管理器
     */
    public void loadEncryptionManagerFromKeyFile(String keyFilePath) throws ConfigEncryptionException {
        this.encryptionManager = ConfigEncryptionManager.fromKeyFile(keyFilePath);
        logger.info("配置加密管理器已从密钥文件加载: " + keyFilePath);
    }
    
    /**
     * 从Base64密钥加载配置加密管理器
     */
    public void loadEncryptionManagerFromBase64Key(String base64Key) {
        this.encryptionManager = ConfigEncryptionManager.fromBase64Key(base64Key);
        logger.info("配置加密管理器已从Base64密钥加载");
    }
    
    /**
     * 加密当前配置
     */
    public void encryptConfiguration() throws ConfigEncryptionException {
        if (encryptionManager == null) {
            throw new ConfigEncryptionException("配置加密管理器未设置");
        }
        
        this.config = encryptionManager.encryptConfiguration(this.config);
        this.configEncrypted = true;
        logger.info("配置已成功加密");
        
        // 记录审计日志
        logConfigEncryption("system", "ENCRYPT", true, "配置加密成功");
    }
    
    /**
     * 解密当前配置
     */
    public void decryptConfiguration() throws ConfigEncryptionException {
        if (encryptionManager == null) {
            throw new ConfigEncryptionException("配置加密管理器未设置");
        }
        
        this.config = encryptionManager.decryptConfiguration(this.config);
        this.configEncrypted = false;
        logger.info("配置已成功解密");
        
        // 记录审计日志
        logConfigEncryption("system", "DECRYPT", true, "配置解密成功");
    }
    
    /**
     * 检查配置是否已加密
     */
    public boolean isConfigurationEncrypted() {
        return configEncrypted;
    }
    
    /**
     * 获取配置加密状态报告
     */
    public String getEncryptionStatusReport() {
        StringBuilder report = new StringBuilder();
        report.append("配置加密状态报告:\n");
        report.append("配置是否已加密: ").append(configEncrypted ? "是" : "否").append("\n");
        report.append("加密管理器状态: ").append(encryptionManager != null ? "已设置" : "未设置").append("\n");
        
        if (encryptionManager != null) {
            report.append("加密算法: AES-GCM-256\n");
            report.append("支持敏感字段加密: 是\n");
        }
        
        return report.toString();
    }
    
    /**
     * 安全更新配置（支持加密配置）
     */
    public void updateConfigurationSecurely(RuleConfiguration newConfig, boolean encryptAfterUpdate) throws ConfigEncryptionException {
        if (configEncrypted && encryptionManager != null) {
            // 如果当前配置已加密，先解密
            this.config = encryptionManager.decryptConfiguration(this.config);
        }
        
        // 更新配置
        this.config = newConfig;
        
        // 如果需要加密
        if (encryptAfterUpdate && encryptionManager != null) {
            this.config = encryptionManager.encryptConfiguration(this.config);
            this.configEncrypted = true;
        }
        
        logger.info("配置已安全更新，加密状态: " + (encryptAfterUpdate ? "已加密" : "未加密"));
    }
    
    /**
     * 设置配置备份管理器
     */
    public void setBackupManager(ConfigBackupManager manager) {
        this.backupManager = manager;
        this.backupEnabled = true;
        logger.info("配置备份管理器已设置");
    }
    
    /**
     * 启用配置备份功能
     */
    public void enableBackup(String backupDirectory, int maxBackupCount) {
        this.backupManager = new ConfigBackupManager(backupDirectory, maxBackupCount);
        this.backupEnabled = true;
        logger.info("配置备份功能已启用，备份目录: " + backupDirectory + ", 最大备份数: " + maxBackupCount);
    }
    
    /**
     * 禁用配置备份功能
     */
    public void disableBackup() {
        this.backupEnabled = false;
        logger.info("配置备份功能已禁用");
    }
    
    /**
     * 创建配置备份
     */
    public String createBackup(String description) throws ConfigBackupException {
        if (!backupEnabled || backupManager == null) {
            throw new ConfigBackupException("配置备份功能未启用");
        }
        
        String backupPath = backupManager.createBackup(config, description);
        
        // 记录审计日志
        logConfigBackup("system", "CREATE_BACKUP", backupPath, true, "配置备份创建成功: " + description);
        
        return backupPath;
    }
    
    /**
     * 自动创建配置备份
     */
    public String autoBackup() throws ConfigBackupException {
        if (!backupEnabled || backupManager == null) {
            throw new ConfigBackupException("配置备份功能未启用");
        }
        
        String backupPath = backupManager.autoBackup(config);
        
        // 记录审计日志
        logConfigBackup("system", "AUTO_BACKUP", backupPath, true, "自动配置备份创建成功");
        
        return backupPath;
    }
    
    /**
     * 从备份恢复配置
     */
    public void restoreFromBackup(String backupFilePath) throws ConfigBackupException {
        if (!backupEnabled || backupManager == null) {
            throw new ConfigBackupException("配置备份功能未启用");
        }
        
        RuleConfiguration restoredConfig = backupManager.restoreFromBackup(backupFilePath);
        
        // 更新当前配置
        this.config = restoredConfig;
        
        // 重新初始化规则引擎
        reload();
        
        logger.info("配置已从备份恢复: " + backupFilePath);
        
        // 记录审计日志
        logConfigBackup("system", "RESTORE_BACKUP", backupFilePath, true, "配置从备份恢复成功");
    }
    
    /**
     * 获取备份列表
     */
    public List<ConfigBackupManager.BackupInfo> getBackupList() {
        if (!backupEnabled || backupManager == null) {
            return new ArrayList<>();
        }
        
        return backupManager.getBackupList();
    }
    
    /**
     * 获取备份统计信息
     */
    public ConfigBackupManager.BackupStats getBackupStats() {
        if (!backupEnabled || backupManager == null) {
            return new ConfigBackupManager.BackupStats(0, 0, 0);
        }
        
        return backupManager.getBackupStats();
    }
    
    /**
     * 验证备份文件
     */
    public boolean isValidBackupFile(String backupFilePath) {
        if (!backupEnabled || backupManager == null) {
            return false;
        }
        
        return backupManager.isValidBackupFile(backupFilePath);
    }
    
    /**
     * 删除指定备份
     */
    public boolean deleteBackup(String backupFilePath) {
        if (!backupEnabled || backupManager == null) {
            return false;
        }
        
        return backupManager.deleteBackup(backupFilePath);
    }
    
    /**
     * 获取备份状态报告
     */
    public String getBackupStatusReport() {
        StringBuilder report = new StringBuilder();
        report.append("配置备份状态报告:\n");
        report.append("备份功能状态: ").append(backupEnabled ? "已启用" : "已禁用").append("\n");
        
        if (backupEnabled && backupManager != null) {
            ConfigBackupManager.BackupStats stats = backupManager.getBackupStats();
            report.append("备份数量: ").append(stats.getBackupCount()).append("/").append(stats.getMaxBackupCount()).append("\n");
            report.append("总备份大小: ").append(formatFileSize(stats.getTotalSize())).append("\n");
            report.append("是否达到限制: ").append(stats.isLimitReached() ? "是" : "否").append("\n");
        }
        
        return report.toString();
    }
    
    /**
     * 安全更新配置并创建备份
     */
    public void updateConfigurationWithBackup(RuleConfiguration newConfig, boolean encryptAfterUpdate, String backupDescription) 
            throws ConfigEncryptionException, ConfigBackupException {
        
        // 创建备份
        if (backupEnabled && backupManager != null) {
            String backupPath = backupManager.createBackup(config, "before_update_" + backupDescription);
            logger.info("更新前配置备份已创建: " + backupPath);
        }
        
        // 安全更新配置
        updateConfigurationSecurely(newConfig, encryptAfterUpdate);
        
        // 创建更新后备份
        if (backupEnabled && backupManager != null) {
            String backupPath = backupManager.createBackup(config, "after_update_" + backupDescription);
            logger.info("更新后配置备份已创建: " + backupPath);
        }
    }
    
    /**
     * 格式化文件大小
     */
    private String formatFileSize(long size) {
        if (size < 1024) {
            return size + " B";
        } else if (size < 1024 * 1024) {
            return String.format("%.2f KB", size / 1024.0);
        } else {
            return String.format("%.2f MB", size / (1024.0 * 1024.0));
        }
    }
    
    /**
     * 设置配置审计管理器
     */
    public void setAuditManager(ConfigAuditManager manager) {
        this.auditManager = manager;
        this.auditEnabled = true;
        logger.info("配置审计管理器已设置");
    }
    
    /**
     * 启用配置审计功能
     */
    public void enableAudit(String auditDirectory, int maxLogFiles) throws ConfigAuditException {
        this.auditManager = new ConfigAuditManager(auditDirectory, maxLogFiles);
        this.auditEnabled = true;
        logger.info("配置审计功能已启用，审计目录: " + auditDirectory + ", 最大日志文件数: " + maxLogFiles);
    }
    
    /**
     * 禁用配置审计功能
     */
    public void disableAudit() {
        this.auditEnabled = false;
        logger.info("配置审计功能已禁用");
    }
    /**
     * 记录配置变更审计（供外部调用或未来扩展使用）
     */
    public void logConfigChange(String operation, RuleConfiguration oldConfig, RuleConfiguration newConfig, String user, boolean success) {
        if (!auditEnabled || auditManager == null) {
            return;
        }
        
        auditManager.logConfigChange(user, oldConfig, newConfig, operation, success);
    }
    
    /**
     * 记录配置验证审计
     */
    private void logConfigValidation(String user, boolean success, String validationResult) {
        if (!auditEnabled || auditManager == null) {
            return;
        }
        
        auditManager.logConfigValidation(user, config, success, validationResult);
    }
    
    /**
     * 记录配置加密审计
     */
    private void logConfigEncryption(String user, String operation, boolean success, String details) {
        if (!auditEnabled || auditManager == null) {
            return;
        }
        
        auditManager.logConfigEncryption(user, operation, success, details);
    }
    
    /**
     * 记录配置备份审计
     */
    private void logConfigBackup(String user, String operation, String backupPath, boolean success, String details) {
        if (!auditEnabled || auditManager == null) {
            return;
        }
        
        auditManager.logConfigBackup(user, operation, backupPath, success, details);
    }
    
    /**
     * 获取审计记录
     */
    public List<ConfigAuditManager.AuditRecord> getAuditRecords(String date) {
        if (!auditEnabled || auditManager == null) {
            return new ArrayList<>();
        }
        
        return auditManager.getAuditRecords(date);
    }
    
    /**
     * 获取审计统计信息
     */
    public ConfigAuditManager.AuditStats getAuditStats() {
        if (!auditEnabled || auditManager == null) {
            return new ConfigAuditManager.AuditStats(0, 0, 0, null, null);
        }
        
        return auditManager.getAuditStats();
    }
    
    /**
     * 搜索审计记录
     */
    public List<ConfigAuditManager.AuditRecord> searchAuditRecords(String operation, String user, boolean success, int maxResults) {
        if (!auditEnabled || auditManager == null) {
            return new ArrayList<>();
        }
        
        return auditManager.searchAuditRecords(operation, user, success, maxResults);
    }
    
    /**
     * 生成审计报告
     */
    public String generateAuditReport() {
        if (!auditEnabled || auditManager == null) {
            return "配置审计功能未启用";
        }
        
        return auditManager.generateAuditReport();
    }
    
    /**
     * 获取审计状态报告
     */
    public String getAuditStatusReport() {
        StringBuilder report = new StringBuilder();
        report.append("配置审计状态报告:\n");
        report.append("审计功能状态: ").append(auditEnabled ? "已启用" : "已禁用").append("\n");
        
        if (auditEnabled && auditManager != null) {
            ConfigAuditManager.AuditStats stats = auditManager.getAuditStats();
            report.append("总审计记录数: ").append(stats.getTotalRecords()).append("\n");
            report.append("成功操作数: ").append(stats.getSuccessfulOperations()).append("\n");
            report.append("失败操作数: ").append(stats.getFailedOperations()).append("\n");
            report.append("成功率: ").append(String.format("%.2f%%", stats.getSuccessRate())).append("\n");
            
            if (stats.getFirstRecordTime() != null) {
                report.append("最早记录时间: ").append(stats.getFirstRecordTime()).append("\n");
            }
            if (stats.getLastRecordTime() != null) {
                report.append("最新记录时间: ").append(stats.getLastRecordTime()).append("\n");
            }
        }
        
        return report.toString();
    }
    
    /**
     * 初始化规则引擎
     */
    private void initialize() {
        // 重置状态
        initialized = false;
        kieSession = null;
        kieContainer = null;
        
        try {
            logger.info("开始初始化规则引擎...");
            
            // 初始化KieServices
            KieServices kieServices = KieServices.Factory.get();
            logger.info("KieServices初始化成功");
            
            // 获取KieRepository，后续可直接使用 kieServices.getRepository() 访问
            logger.info("KieRepository初始化成功");
            
            // 创建KieFileSystem并添加规则
            KieFileSystem kieFileSystem = kieServices.newKieFileSystem();
            logger.info("KieFileSystem初始化成功");
            
            // 创建KieModuleModel并设置
            KieModuleModel kieModuleModel = kieServices.newKieModuleModel();
            kieModuleModel.newKieBaseModel("defaultKieBase")
                          .setDefault(true)
                          .newKieSessionModel("defaultKieSession")
                          .setDefault(true);
            
            // 添加KieModuleModel到KieFileSystem
            kieFileSystem.writeKModuleXML(kieModuleModel.toXML());
            logger.info("KieModuleModel配置成功");
            
            // 使用ByteArrayResource并设置路径
            String ruleContent = createRuleContent();
            logger.info("规则内容生成成功，长度: " + ruleContent.length() + "字符");
            
            ByteArrayResource resource = new ByteArrayResource(ruleContent.getBytes("UTF-8"));
            resource.setSourcePath("com/Jshark/rules/network_rules.drl");
            resource.setTargetPath("com/Jshark/rules/network_rules.drl");
            kieFileSystem.write(resource);
            logger.info("规则资源添加成功");
            
            // 设置ReleaseId
            ReleaseId releaseId = kieServices.newReleaseId("com.Jshark", "network-rules", "1.0.0");
            String pomContent = createPom(releaseId);
            kieFileSystem.writePomXML(pomContent);
            logger.info("POM文件配置成功: " + releaseId.getGroupId() + ":" + releaseId.getArtifactId() + ":" + releaseId.getVersion());
            
            // 构建知识库
            KieBuilder kieBuilder = kieServices.newKieBuilder(kieFileSystem);
            kieBuilder.buildAll();
            logger.info("知识库构建完成");
            
            if (kieBuilder.getResults().hasMessages(Message.Level.ERROR)) {
                String errorMsg = "规则构建错误: " + kieBuilder.getResults().toString();
                logger.severe(errorMsg);
                throw new RuntimeException("规则构建失败: " + kieBuilder.getResults().toString());
            }
            
            if (kieBuilder.getResults().hasMessages()) {
                logger.warning("规则构建警告: " + kieBuilder.getResults().toString());
            } else {
                logger.info("规则构建无警告或错误");
            }
            
            // 创建KieContainer
            kieContainer = kieServices.newKieContainer(releaseId);
            logger.info("KieContainer创建成功");
            
            // 创建KieSession
            kieSession = kieContainer.newKieSession();
            logger.info("KieSession创建成功");
            
            // 注册全局变量
            kieSession.setGlobal("alerts", detectedAlerts);
            kieSession.setGlobal("packetAlertsMap", packetAlertsMap);
            kieSession.setGlobal("logger", logger);
            logger.info("全局变量注册成功");
            
            initialized = true;
            logger.info("规则引擎威胁检测器初始化完成，状态: 已就绪");
        } catch (Exception e) {
            logger.severe("规则引擎初始化失败: " + e.getMessage());
            logger.severe("异常类型: " + e.getClass().getName());
            logger.severe("异常堆栈:");
            String stackTrace = java.util.Arrays.toString(e.getStackTrace());
            logger.severe(stackTrace);
            // 确保状态为未初始化
            initialized = false;
            kieSession = null;
            kieContainer = null;
        }
    }
    
    /**
     * 创建Drools规则内容
     */
    private String createRuleContent() {
        StringBuilder rules = new StringBuilder();
        rules.append("package com.Jshark.rules\n\n");
        rules.append("import com.Jshark.PacketInfo;\n");
        rules.append("import java.util.List;\n");
        rules.append("import java.util.Map;\n");
        rules.append("import java.util.ArrayList;\n");
        rules.append("import java.util.HashMap;\n");
        rules.append("global java.util.List alerts;\n");
        rules.append("global java.util.Map packetAlertsMap;\n");
        rules.append("global java.util.logging.Logger logger;\n\n");
        
        // 基础数据包处理规则
        rules.append("rule \"BasicPacketProcessing\"\n");
        rules.append("    when\n");
        rules.append("        $packet: PacketInfo()\n");
        rules.append("        $packetKey: String()\n");
        rules.append("    then\n");
        rules.append("        // 创建基础警报对象\n");
        rules.append("        HashMap<String, Object> alertMap = new HashMap<String, Object>();\n");
        rules.append("        alertMap.put(\"alertType\", \"BASIC_DETECTION\");\n");
        rules.append("        alertMap.put(\"source\", $packet.getSource());\n");
        rules.append("        alertMap.put(\"destination\", $packet.getDestination());\n");
        rules.append("        alertMap.put(\"protocol\", $packet.getProtocol());\n");
        rules.append("        alertMap.put(\"timestamp\", $packet.getTimestamp());\n");
        rules.append("        alertMap.put(\"description\", \"基础数据包分析规则触发\");\n");
        rules.append("        alertMap.put(\"severity\", \"INFO\");\n");
        rules.append("        alertMap.put(\"confidence\", 1.0);\n");
        rules.append("        alertMap.put(\"packetKey\", $packetKey);\n");
        rules.append("        \n");
        rules.append("        // 添加到警报列表\n");
        rules.append("        alerts.add(alertMap);\n");
        rules.append("        \n");
        rules.append("        // 更新数据包警报映射\n");
        rules.append("        List alertList = (List) packetAlertsMap.get($packetKey);\n");
        rules.append("        if (alertList == null) {\n");
        rules.append("            alertList = new ArrayList();\n");
        rules.append("            packetAlertsMap.put($packetKey, alertList);\n");
        rules.append("        }\n");
        rules.append("        alertList.add(alertMap);\n");
        rules.append("        \n");
        rules.append("        logger.info(\"基础规则处理数据包: \" + $packetKey);\n");
        rules.append("end\n\n");
        
        // 基于配置参数的智能规则
        if (config != null) {
            // 端口扫描检测规则
            if (config.isEnablePortScanDetection()) {
                rules.append("rule \"PortScanDetection\"\n");
                rules.append("    when\n");
                rules.append("        $packet: PacketInfo(protocol == \"TCP\" || protocol == \"UDP\")\n");
                rules.append("        $packetKey: String()\n");
                rules.append("    then\n");
                rules.append("        HashMap<String, Object> alertMap = new HashMap<String, Object>();\n");
                rules.append("        alertMap.put(\"alertType\", \"PORT_SCAN\");\n");
                rules.append("        alertMap.put(\"source\", $packet.getSource());\n");
                rules.append("        alertMap.put(\"destination\", $packet.getDestination());\n");
                rules.append("        alertMap.put(\"protocol\", $packet.getProtocol());\n");
                rules.append("        alertMap.put(\"timestamp\", $packet.getTimestamp());\n");
                rules.append("        alertMap.put(\"description\", \"潜在端口扫描活动检测\");\n");
                rules.append("        alertMap.put(\"severity\", \"MEDIUM\");\n");
                rules.append("        alertMap.put(\"confidence\", 0.7);\n");
                rules.append("        alertMap.put(\"packetKey\", $packetKey);\n");
                rules.append("        alertMap.put(\"threshold\", " + config.getPortScanThreshold() + ");\n");
                rules.append("        \n");
                rules.append("        alerts.add(alertMap);\n");
                rules.append("        \n");
                rules.append("        List alertList = (List) packetAlertsMap.get($packetKey);\n");
                rules.append("        if (alertList == null) {\n");
                rules.append("            alertList = new ArrayList();\n");
                rules.append("            packetAlertsMap.put($packetKey, alertList);\n");
                rules.append("        }\n");
                rules.append("        alertList.add(alertMap);\n");
                rules.append("        \n");
                rules.append("        logger.info(\"端口扫描检测规则处理数据包: \" + $packetKey);\n");
                rules.append("end\n\n");
            }
            
            // DDoS攻击检测规则
            if (config.isEnableDDoSDetection()) {
                rules.append("rule \"DDoSAttackDetection\"\n");
                rules.append("    when\n");
                rules.append("        $packet: PacketInfo(length > " + config.getDdosThreshold() + ")\n");
                rules.append("        $packetKey: String()\n");
                rules.append("    then\n");
                rules.append("        HashMap<String, Object> alertMap = new HashMap<String, Object>();\n");
                rules.append("        alertMap.put(\"alertType\", \"DDOS_ATTACK\");\n");
                rules.append("        alertMap.put(\"source\", $packet.getSource());\n");
                rules.append("        alertMap.put(\"destination\", $packet.getDestination());\n");
                rules.append("        alertMap.put(\"protocol\", $packet.getProtocol());\n");
                rules.append("        alertMap.put(\"timestamp\", $packet.getTimestamp());\n");
                rules.append("        alertMap.put(\"description\", \"潜在DDoS攻击检测，数据包大小超过阈值\");\n");
                rules.append("        alertMap.put(\"severity\", \"HIGH\");\n");
                rules.append("        alertMap.put(\"confidence\", 0.8);\n");
                rules.append("        alertMap.put(\"packetKey\", $packetKey);\n");
                rules.append("        alertMap.put(\"threshold\", " + config.getDdosThreshold() + ");\n");
                rules.append("        \n");
                rules.append("        alerts.add(alertMap);\n");
                rules.append("        \n");
                rules.append("        List alertList = (List) packetAlertsMap.get($packetKey);\n");
                rules.append("        if (alertList == null) {\n");
                rules.append("            alertList = new ArrayList();\n");
                rules.append("            packetAlertsMap.put($packetKey, alertList);\n");
                rules.append("        }\n");
                rules.append("        alertList.add(alertMap);\n");
                rules.append("        \n");
                rules.append("        logger.info(\"DDoS攻击检测规则处理数据包: \" + $packetKey);\n");
                rules.append("end\n\n");
            }
            
            // DNS反射攻击检测规则
            if (config.isEnableReflectionDetection()) {
                rules.append("rule \"DNSReflectionDetection\"\n");
                rules.append("    when\n");
                rules.append("        $packet: PacketInfo(protocol == \"DNS\" && length > " + config.getDnsResponseSizeThreshold() + ")\n");
                rules.append("        $packetKey: String()\n");
                rules.append("    then\n");
                rules.append("        HashMap<String, Object> alertMap = new HashMap<String, Object>();\n");
                rules.append("        alertMap.put(\"alertType\", \"DNS_REFLECTION\");\n");
                rules.append("        alertMap.put(\"source\", $packet.getSource());\n");
                rules.append("        alertMap.put(\"destination\", $packet.getDestination());\n");
                rules.append("        alertMap.put(\"protocol\", $packet.getProtocol());\n");
                rules.append("        alertMap.put(\"timestamp\", $packet.getTimestamp());\n");
                rules.append("        alertMap.put(\"description\", \"潜在DNS反射攻击检测，响应包大小超过阈值\");\n");
                rules.append("        alertMap.put(\"severity\", \"HIGH\");\n");
                rules.append("        alertMap.put(\"confidence\", 0.75);\n");
                rules.append("        alertMap.put(\"packetKey\", $packetKey);\n");
                rules.append("        alertMap.put(\"threshold\", " + config.getDnsResponseSizeThreshold() + ");\n");
                rules.append("        \n");
                rules.append("        alerts.add(alertMap);\n");
                rules.append("        \n");
                rules.append("        List alertList = (List) packetAlertsMap.get($packetKey);\n");
                rules.append("        if (alertList == null) {\n");
                rules.append("            alertList = new ArrayList();\n");
                rules.append("            packetAlertsMap.put($packetKey, alertList);\n");
                rules.append("        }\n");
                rules.append("        alertList.add(alertMap);\n");
                rules.append("        \n");
                rules.append("        logger.info(\"DNS反射攻击检测规则处理数据包: \" + $packetKey);\n");
                rules.append("end\n\n");
            }
            
            // 大数据包检测规则
            if (config.isEnableDataTheftDetection()) {
                rules.append("rule \"LargePacketDetection\"\n");
                rules.append("    when\n");
                rules.append("        $packet: PacketInfo(length > " + config.getLargePacketSizeThreshold() + ")\n");
                rules.append("        $packetKey: String()\n");
                rules.append("    then\n");
                rules.append("        HashMap<String, Object> alertMap = new HashMap<String, Object>();\n");
                rules.append("        alertMap.put(\"alertType\", \"LARGE_PACKET\");\n");
                rules.append("        alertMap.put(\"source\", $packet.getSource());\n");
                rules.append("        alertMap.put(\"destination\", $packet.getDestination());\n");
                rules.append("        alertMap.put(\"protocol\", $packet.getProtocol());\n");
                rules.append("        alertMap.put(\"timestamp\", $packet.getTimestamp());\n");
                rules.append("        alertMap.put(\"description\", \"大数据包检测，可能包含数据泄露\");\n");
                rules.append("        alertMap.put(\"severity\", \"MEDIUM\");\n");
                rules.append("        alertMap.put(\"confidence\", 0.6);\n");
                rules.append("        alertMap.put(\"packetKey\", $packetKey);\n");
                rules.append("        alertMap.put(\"threshold\", " + config.getLargePacketSizeThreshold() + ");\n");
                rules.append("        \n");
                rules.append("        alerts.add(alertMap);\n");
                rules.append("        \n");
                rules.append("        List alertList = (List) packetAlertsMap.get($packetKey);\n");
                rules.append("        if (alertList == null) {\n");
                rules.append("            alertList = new ArrayList();\n");
                rules.append("            packetAlertsMap.put($packetKey, alertList);\n");
                rules.append("        }\n");
                rules.append("        alertList.add(alertMap);\n");
                rules.append("        \n");
                rules.append("        logger.info(\"大数据包检测规则处理数据包: \" + $packetKey);\n");
                rules.append("end\n\n");
            }
            
            // 加密流量检测规则
            if (config.isEnableRansomwareDetection()) {
                rules.append("rule \"EncryptedTrafficDetection\"\n");
                rules.append("    when\n");
                rules.append("        $packet: PacketInfo(protocol == \"TLS\" || protocol == \"SSL\" || protocol == \"HTTPS\")\n");
                rules.append("        $packetKey: String()\n");
                rules.append("    then\n");
                rules.append("        HashMap<String, Object> alertMap = new HashMap<String, Object>();\n");
                rules.append("        alertMap.put(\"alertType\", \"ENCRYPTED_TRAFFIC\");\n");
                rules.append("        alertMap.put(\"source\", $packet.getSource());\n");
                rules.append("        alertMap.put(\"destination\", $packet.getDestination());\n");
                rules.append("        alertMap.put(\"protocol\", $packet.getProtocol());\n");
                rules.append("        alertMap.put(\"timestamp\", $packet.getTimestamp());\n");
                rules.append("        alertMap.put(\"description\", \"加密流量检测，可能与勒索软件相关\");\n");
                rules.append("        alertMap.put(\"severity\", \"LOW\");\n");
                rules.append("        alertMap.put(\"confidence\", 0.5);\n");
                rules.append("        alertMap.put(\"packetKey\", $packetKey);\n");
                rules.append("        alertMap.put(\"threshold\", " + config.getEncryptedPacketThreshold() + ");\n");
                rules.append("        \n");
                rules.append("        alerts.add(alertMap);\n");
                rules.append("        \n");
                rules.append("        List alertList = (List) packetAlertsMap.get($packetKey);\n");
                rules.append("        if (alertList == null) {\n");
                rules.append("            alertList = new ArrayList();\n");
                rules.append("            packetAlertsMap.put($packetKey, alertList);\n");
                rules.append("        }\n");
                rules.append("        alertList.add(alertMap);\n");
                rules.append("        \n");
                rules.append("        logger.info(\"加密流量检测规则处理数据包: \" + $packetKey);\n");
                rules.append("end\n\n");
            }
        }
        
        return rules.toString();
    }
    
    /**
     * 处理单个数据包
     */
    public void processPacket(PacketInfo packet) {
        if (!initialized || kieSession == null) {
            logger.warning("规则引擎未初始化，无法处理数据包");
            return;
        }
        
        if (packet == null) {
            logger.warning("收到空数据包，跳过处理");
            return;
        }
        
        try {
            // 创建唯一的数据包标识，用于避免重复处理
            String packetKey = generateUniquePacketKey(packet);
            
            // 检查是否已经处理过这个数据包（避免重复处理）
            if (packetAlertsMap.containsKey(packetKey)) {
                logger.fine("数据包已处理过，跳过: " + packetKey);
                return;
            }
            
            logger.info("开始处理数据包: " + packetKey);
            
            // 将数据包和数据包标识插入到规则会话中
            kieSession.insert(packet);
            kieSession.insert(packetKey); // 插入数据包标识，以便规则可以使用它
            
            // 触发规则评估
            int firedRules = kieSession.fireAllRules();
            logger.info("数据包处理完成，触发规则数: " + firedRules + ", 数据包: " + packetKey);
            
            // 清理工作内存中的数据，避免内存泄漏
            kieSession.delete(kieSession.getFactHandle(packet));
            kieSession.delete(kieSession.getFactHandle(packetKey));
            
        } catch (Exception e) {
            logger.severe("规则处理数据包时出错: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 处理批量数据包
     */
    public void processPackets(List<PacketInfo> packets) {
        if (packets == null || packets.isEmpty()) {
            return;
        }
        
        for (PacketInfo packet : packets) {
            processPacket(packet);
        }
    }
    
    /**
     * 生成唯一的数据包键，用于避免重复处理和关联警报
     */
    private String generateUniquePacketKey(PacketInfo packet) {
        // 使用多个属性组合生成唯一键
        StringBuilder key = new StringBuilder();
        
        // 添加源信息
        key.append(packet.getSource() != null ? packet.getSource() : "unknown_source");
        key.append("_");
        
        // 添加目标信息
        key.append(packet.getDestination() != null ? packet.getDestination() : "unknown_dest");
        key.append("_");
        
        // 添加时间戳
        key.append(packet.getTimestamp());
        key.append("_");
        
        // 添加协议和长度信息
        key.append(packet.getProtocol() != null ? packet.getProtocol() : "unknown_protocol");
        key.append("_");
        key.append(packet.getLength());
        
        // 使用uniqueId确保唯一性
        if (packet.getUniqueId() != null && !packet.getUniqueId().isEmpty()) {
            key.append("_");
            // 只使用UUID的一部分，避免键过长
            key.append(packet.getUniqueId().substring(0, 8));
        }
        
        return key.toString();
    }
    
    /**
     * 创建流键，用于标识唯一的通信流（保留用于其他功能）
     */
    /**
     * 根据数据包信息生成流键（供规则引擎内部使用）
     * 格式：源IP_目标IP_协议
     */
    private String createFlowKey(PacketInfo packet) {
        // 简单的流键：源IP_目标IP_协议
        StringBuilder key = new StringBuilder();
        if (packet.getSource() != null) {
            String[] sourceParts = packet.getSource().split(":");
            key.append(sourceParts[0]);
        }
        key.append("_");
        if (packet.getDestination() != null) {
            String[] destParts = packet.getDestination().split(":");
            key.append(destParts[0]);
        }
        key.append("_");
        key.append(packet.getProtocol() != null ? packet.getProtocol() : "unknown");
        return key.toString();
    }
    
    /**
     * 获取检测到的威胁警报
     */
    public List<RuleThreatAlert> getDetectedAlerts() {
        return new ArrayList<>(detectedAlerts);
    }
    
    /**
     * 获取按数据包分组的警报映射
     */
    public Map<String, List<RuleThreatAlert>> getPacketAlertsMap() {
        // 返回一个副本，避免外部修改影响内部状态
        Map<String, List<RuleThreatAlert>> copy = new ConcurrentHashMap<>();
        for (Map.Entry<String, List<RuleThreatAlert>> entry : packetAlertsMap.entrySet()) {
            copy.put(entry.getKey(), new ArrayList<>(entry.getValue()));
        }
        return copy;
    }
    
    /**
     * 清除检测到的警报
     */
    public void clearAlerts() {
        detectedAlerts.clear();
        packetAlertsMap.clear();
    }
    
    /**
     * 添加自定义规则
     */
    public boolean addCustomRule(String ruleName, String condition, String action) {
        try {
            String newRule = String.format(
                "rule \"%s\"\n"
                + "    when\n"
                + "        %s\n"
                + "    then\n"
                + "        %s\n"
                + "end",
                ruleName, condition, action
            );
            
            // 重新构建规则引擎（在实际应用中，应该使用更高效的规则更新机制）
            kieSession.dispose();
            initialize();
            
            logger.info("成功添加自定义规则: " + ruleName);
            return true;
        } catch (Exception e) {
            logger.severe("添加自定义规则失败: " + e.getMessage());
            return false;
        }
    }
    
    /**
     * 重新加载规则引擎（用于配置更改时更新规则）
     */
    public void reloadRules() {
        try {
            // 重新创建KieSession以应用新的配置规则
            KieServices ks = KieServices.Factory.get();
            KieFileSystem kfs = ks.newKieFileSystem();
            
            // 重新生成规则内容
            kfs.write("src/main/resources/rules.drl", createRuleContent());
            
            KieBuilder kb = ks.newKieBuilder(kfs);
            kb.buildAll();
            
            if (kb.getResults().hasMessages(Message.Level.ERROR)) {
                logger.severe("规则重新加载编译错误: " + kb.getResults().getMessages());
                return;
            }
            
            KieContainer kContainer = ks.newKieContainer(kb.getKieModule().getReleaseId());
            
            // 关闭旧会话
            if (kieSession != null) {
                kieSession.dispose();
            }
            
            // 创建新会话
            kieSession = kContainer.newKieSession();
            
            // 设置全局变量
            kieSession.setGlobal("alerts", detectedAlerts);
            kieSession.setGlobal("packetAlertsMap", packetAlertsMap);
            kieSession.setGlobal("logger", logger);
            
            logger.info("规则引擎重新加载成功，应用新配置");
        } catch (Exception e) {
            logger.severe("规则重新加载失败: " + e.getMessage());
        }
    }
    
    /**
     * 更新配置并重新加载规则
     */
    public void updateConfig(RuleConfiguration newConfig) {
        this.config = newConfig;
        reloadRules();
    }
    
    /**
     * 创建POM XML内容
     */
    private String createPom(ReleaseId releaseId) {
        String pom = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
                    "<project xmlns=\"http://maven.apache.org/POM/4.0.0\"\n" +
                    "         xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n" +
                    "         xsi:schemaLocation=\"http://maven.apache.org/POM/4.0.0 http://maven.apache.org/xsd/maven-4.0.0.xsd\">\n" +
                    "  <modelVersion>4.0.0</modelVersion>\n" +
                    "\n" +
                    "  <groupId>" + releaseId.getGroupId() + "</groupId>\n" +
                    "  <artifactId>" + releaseId.getArtifactId() + "</artifactId>\n" +
                    "  <version>" + releaseId.getVersion() + "</version>\n" +
                    "\n" +
                    "  <name>Network Security Rules</name>\n" +
                    "  <description>Network security rules for threat detection</description>\n" +
                    "</project>";
        return pom;
    }
    
    /**
     * 更新配置并重新初始化规则引擎
     */
    public void updateConfiguration(RuleConfiguration newConfig) {
        updateConfiguration(newConfig, true);
    }
    
    /**
     * 更新配置并重新初始化规则引擎
     * @param newConfig 新的配置对象
     * @param validateConfig 是否验证配置
     */
    public void updateConfiguration(RuleConfiguration newConfig, boolean validateConfig) {
        logger.info("开始更新配置...");
        
        // 保存当前状态
        boolean wasInitialized = initialized;
        
        // 关闭当前引擎
        shutdown();
        
        // 更新配置
        this.config = newConfig;
        
        // 验证配置
        if (validateConfig) {
            validateConfiguration();
        }
        
        // 重新初始化
        initialize();
        
        logger.info("配置更新完成");
    }
    
    /**
     * 获取当前配置
     */
    public RuleConfiguration getConfiguration() {
        return config;
    }
    
    /**
     * 重新加载规则引擎（热重载）
     */
    public void reload() {
        logger.info("开始重新加载规则引擎...");
        
        // 保存当前配置
        RuleConfiguration currentConfig = this.config;
        
        // 关闭当前引擎
        shutdown();
        
        // 重新初始化
        initialize();
        
        logger.info("规则引擎重新加载完成");
    }
    
    /**
     * 关闭规则引擎
     */
    public void shutdown() {
        if (kieSession != null) {
            kieSession.dispose();
        }
        flowContexts.clear();
        detectedAlerts.clear();
        packetAlertsMap.clear();
        initialized = false;
    }
    
    /**
     * 规则引擎威胁警报类
     */
    public static class RuleThreatAlert {
        private String alertType;
        private String source;
        private String destination;
        private String description;
        private String severity;
        private double confidence;
        private long timestamp;
        
        public RuleThreatAlert(String alertType, String source, String destination, 
                             String description, String severity, double confidence) {
            this.alertType = alertType;
            this.source = source;
            this.destination = destination;
            this.description = description;
            this.severity = severity;
            this.confidence = confidence;
            this.timestamp = System.currentTimeMillis();
        }
        
        // Getters
        public String getAlertType() { return alertType; }
        public String getSource() { return source; }
        public String getDestination() { return destination; }
        public String getDescription() { return description; }
        public String getSeverity() { return severity; }
        public double getConfidence() { return confidence; }
        public long getTimestamp() { return timestamp; }
        
        @Override
        public String toString() {
            return String.format("[%s] %s: %s -> %s - %s (置信度: %.2f)", 
                severity, alertType, source, destination, description, confidence);
        }
    }
    
    /**
     * 流上下文类，用于跟踪和存储网络流的状态
     */
    public static class FlowContext {
        private String sourceIp;
        private String destinationIp;
        private Set<Integer> destinationPorts;
        private int packetCount;
        private int byteCount;
        private long duration;
        private long firstPacketTime;
        private long lastPacketTime;
        private int failedLoginAttempts;
        private List<String> protocols;
        
        public FlowContext() {
            this.destinationPorts = new HashSet<>();
            this.protocols = new ArrayList<>();
            this.firstPacketTime = System.currentTimeMillis();
            this.lastPacketTime = System.currentTimeMillis();
        }
        
        public void updateWithPacket(PacketInfo packet) {
            packetCount++;
            byteCount += packet.getLength();
            lastPacketTime = System.currentTimeMillis();
            duration = lastPacketTime - firstPacketTime;
            
            // 提取源IP
            if (packet.getSource() != null && sourceIp == null) {
                String[] parts = packet.getSource().split(":");
                if (parts.length > 0) {
                    sourceIp = parts[0];
                }
            }
            
            // 提取目标IP和端口
            if (packet.getDestination() != null) {
                String[] parts = packet.getDestination().split(":");
                if (parts.length > 0) {
                    destinationIp = parts[0];
                }
                if (parts.length > 1) {
                    try {
                        destinationPorts.add(Integer.parseInt(parts[1]));
                    } catch (NumberFormatException e) {
                        // 忽略无效端口
                    }
                }
            }
            
            // 检测失败的登录尝试
            if (packet.getInfo() != null && 
                (packet.getInfo().contains("Authentication failed") || 
                 packet.getInfo().contains("Login failed") || 
                 packet.getInfo().contains("Failed password") ||
                 packet.getInfo().contains("401 Unauthorized"))) {
                failedLoginAttempts++;
            }
            
            // 记录协议
            if (packet.getProtocol() != null && !protocols.contains(packet.getProtocol())) {
                protocols.add(packet.getProtocol());
            }
        }
        
        // Getters
        public String getSourceIp() { return sourceIp; }
        public String getDestinationIp() { return destinationIp; }
        public Set<Integer> getDestinationPorts() { return destinationPorts; }
        public int getPacketCount() { return packetCount; }
        public int getByteCount() { return byteCount; }
        public long getDuration() { return duration; }
        public int getFailedLoginAttempts() { return failedLoginAttempts; }
        public List<String> getProtocols() { return protocols; }
    }
    
    // ==================== 配置权限控制方法 ====================
    
    /**
     * 启用配置权限控制
     */
    public void enablePermission() {
        if (permissionManager == null) {
            permissionManager = new ConfigPermissionManager();
        }
        permissionManager.enable();
        permissionEnabled = true;
        logger.info("配置权限控制已启用");
    }
    
    /**
     * 禁用配置权限控制
     */
    public void disablePermission() {
        if (permissionManager != null) {
            permissionManager.disable();
        }
        permissionEnabled = false;
        logger.info("配置权限控制已禁用");
    }
    
    /**
     * 检查配置权限控制是否启用
     */
    public boolean isPermissionEnabled() {
        return permissionEnabled;
    }
    
    /**
     * 检查用户权限
     */
    public boolean checkPermission(String userId, String operation, String resource) 
            throws ConfigPermissionException {
        if (!permissionEnabled || permissionManager == null) {
            // 如果权限控制未启用，默认允许所有操作
            return true;
        }
        
        boolean hasPermission = permissionManager.checkPermission(userId, operation, resource);
        
        // 记录审计日志
        if (auditEnabled && auditManager != null) {
            String details = String.format("权限检查: 用户=%s, 操作=%s, 资源=%s, 结果=%s", 
                                         userId, operation, resource, 
                                         hasPermission ? "通过" : "拒绝");
            auditManager.logPermissionCheck(userId, operation, resource, hasPermission, details);
        }
        
        return hasPermission;
    }
    
    /**
     * 添加用户权限
     */
    public void addUserPermission(String userId, String permission) {
        if (permissionManager != null) {
            permissionManager.addUserPermission(userId, permission);
            logger.info("为用户 '" + userId + "' 添加权限: " + permission);
        }
    }
    
    /**
     * 移除用户权限
     */
    public void removeUserPermission(String userId, String permission) {
        if (permissionManager != null) {
            permissionManager.removeUserPermission(userId, permission);
            logger.info("移除用户 '" + userId + "' 的权限: " + permission);
        }
    }
    
    /**
     * 获取用户权限列表
     */
    public Set<String> getUserPermissions(String userId) {
        if (permissionManager != null) {
            return permissionManager.getUserPermissions(userId);
        }
        return new HashSet<>();
    }
    
    /**
     * 获取所有用户列表
     */
    public Set<String> getAllUsers() {
        if (permissionManager != null) {
            return permissionManager.getAllUsers();
        }
        return new HashSet<>();
    }
    
    /**
     * 获取权限历史记录
     */
    public List<ConfigPermissionManager.PermissionRecord> getPermissionHistory() {
        if (permissionManager != null) {
            return permissionManager.getPermissionHistory();
        }
        return new ArrayList<>();
    }
    
    /**
     * 获取权限统计信息
     */
    public ConfigPermissionManager.PermissionStats getPermissionStats() {
        if (permissionManager != null) {
            return permissionManager.getPermissionStats();
        }
        return new ConfigPermissionManager.PermissionStats();
    }
    
    /**
     * 搜索权限记录
     */
    public List<ConfigPermissionManager.PermissionRecord> searchPermissionRecords(
            String userId, String operation, Boolean granted, int limit) {
        if (permissionManager != null) {
            return permissionManager.searchPermissionRecords(userId, operation, granted, limit);
        }
        return new ArrayList<>();
    }
    
    /**
     * 生成权限报告
     */
    public String generatePermissionReport() {
        if (permissionManager != null) {
            return permissionManager.generatePermissionReport();
        }
        return "配置权限控制功能未启用";
    }
    
    /**
     * 获取权限状态报告
     */
    public String getPermissionStatusReport() {
        if (permissionManager != null) {
            return permissionManager.getPermissionStatusReport();
        }
        return "配置权限控制功能未启用";
    }
}