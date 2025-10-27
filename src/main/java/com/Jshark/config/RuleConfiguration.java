package com.Jshark.config;

import java.util.*;

/**
 * Rule Configuration Class - Manages all threat detection rules and threshold configurations
 */
public class RuleConfiguration {
    // Detection threshold configurations
    private int portScanThreshold = 15;
    private int bruteForceThreshold = 8;
    private int ddosThreshold = 150;
    private long timeWindowMs = 60000;
    private int dnsPacketThreshold = 30;
    private int dnsResponseSizeThreshold = 2000;
    private int largePacketSizeThreshold = 3000;
    private int dataTransferThreshold = 500000;
    private int encryptedPacketThreshold = 10;
    
    // Enable/Disable specific detection rules
    private boolean enablePortScanDetection = true;
    private boolean enableBruteForceDetection = true;
    private boolean enableDDoSDetection = true;
    private boolean enableReflectionDetection = true;
    private boolean enableInjectionDetection = true;
    private boolean enableDataTheftDetection = true;
    private boolean enableRansomwareDetection = true;
    
    // Advanced detection configuration
    private boolean useAdvancedDetection = true;
    private boolean hybridMode = true;
    private String mlClassifierType = "J48";
    
    // Custom rules list
    private List<CustomRule> customRules = new ArrayList<>();
    
    // Configuration metadata
    private String ruleName = "默认配置";
    private String ruleDescription = "默认威胁检测配置";
    private String configVersion = "2.0";
    private String configDescription = "Jshark网络威胁检测示例配置文件";
    private List<String> applicableEnvironments = new ArrayList<>();
    private MaintenanceInfo maintenance = new MaintenanceInfo();
    
    // Default configuration instance
    private static final RuleConfiguration DEFAULT_CONFIG = new RuleConfiguration();
    
    /**
     * Maintenance Information Class
     */
    public static class MaintenanceInfo {
        private String lastUpdated = "Mon Oct 27";
        private String maintainer = "Jshark安全团队";
        private String contact = "security@example.com";
        
        public MaintenanceInfo() {}
        
        public String getLastUpdated() {
            return lastUpdated;
        }
        
        public void setLastUpdated(String lastUpdated) {
            this.lastUpdated = lastUpdated;
        }
        
        public String getMaintainer() {
            return maintainer;
        }
        
        public void setMaintainer(String maintainer) {
            this.maintainer = maintainer;
        }
        
        public String getContact() {
            return contact;
        }
        
        public void setContact(String contact) {
            this.contact = contact;
        }
    }
    
    /**
     * Custom Rule Class
     */
    public static class CustomRule {
        private String name;
        private String pattern;
        private String severity;
        private String description;
        private String category;
        
        public CustomRule() {}
        
        public CustomRule(String name, String pattern, String severity) {
            this.name = name;
            this.pattern = pattern;
            this.severity = severity;
        }
        
        public String getName() {
            return name;
        }
        
        public void setName(String name) {
            this.name = name;
        }
        
        public String getPattern() {
            return pattern;
        }
        
        public void setPattern(String pattern) {
            this.pattern = pattern;
        }
        
        public String getSeverity() {
            return severity;
        }
        
        public void setSeverity(String severity) {
            this.severity = severity;
        }
        
        public String getDescription() {
            return description;
        }
        
        public void setDescription(String description) {
            this.description = description;
        }
        
        public String getCategory() {
            return category;
        }
        
        public void setCategory(String category) {
            this.category = category;
        }
    }
    
    // Getters and Setters
    public int getPortScanThreshold() {
        return portScanThreshold;
    }
    
    public void setPortScanThreshold(int portScanThreshold) {
        this.portScanThreshold = portScanThreshold;
    }
    
    public int getBruteForceThreshold() {
        return bruteForceThreshold;
    }
    
    public void setBruteForceThreshold(int bruteForceThreshold) {
        this.bruteForceThreshold = bruteForceThreshold;
    }
    
    public int getDdosThreshold() {
        return ddosThreshold;
    }
    
    public void setDdosThreshold(int ddosThreshold) {
        this.ddosThreshold = ddosThreshold;
    }
    
    public long getTimeWindowMs() {
        return timeWindowMs;
    }
    
    public void setTimeWindowMs(long timeWindowMs) {
        this.timeWindowMs = timeWindowMs;
    }
    
    public int getDnsPacketThreshold() {
        return dnsPacketThreshold;
    }
    
    public void setDnsPacketThreshold(int dnsPacketThreshold) {
        this.dnsPacketThreshold = dnsPacketThreshold;
    }
    
    public int getDnsResponseSizeThreshold() {
        return dnsResponseSizeThreshold;
    }
    
    public void setDnsResponseSizeThreshold(int dnsResponseSizeThreshold) {
        this.dnsResponseSizeThreshold = dnsResponseSizeThreshold;
    }
    
    public int getLargePacketSizeThreshold() {
        return largePacketSizeThreshold;
    }
    
    public void setLargePacketSizeThreshold(int largePacketSizeThreshold) {
        this.largePacketSizeThreshold = largePacketSizeThreshold;
    }
    
    public int getDataTransferThreshold() {
        return dataTransferThreshold;
    }
    
    public void setDataTransferThreshold(int dataTransferThreshold) {
        this.dataTransferThreshold = dataTransferThreshold;
    }
    
    public int getEncryptedPacketThreshold() {
        return encryptedPacketThreshold;
    }
    
    public void setEncryptedPacketThreshold(int encryptedPacketThreshold) {
        this.encryptedPacketThreshold = encryptedPacketThreshold;
    }
    
    public boolean isEnablePortScanDetection() {
        return enablePortScanDetection;
    }
    
    public void setEnablePortScanDetection(boolean enablePortScanDetection) {
        this.enablePortScanDetection = enablePortScanDetection;
    }
    
    public boolean isEnableBruteForceDetection() {
        return enableBruteForceDetection;
    }
    
    public void setEnableBruteForceDetection(boolean enableBruteForceDetection) {
        this.enableBruteForceDetection = enableBruteForceDetection;
    }
    
    public boolean isEnableDDoSDetection() {
        return enableDDoSDetection;
    }
    
    public void setEnableDDoSDetection(boolean enableDDoSDetection) {
        this.enableDDoSDetection = enableDDoSDetection;
    }
    
    public boolean isEnableReflectionDetection() {
        return enableReflectionDetection;
    }
    
    public void setEnableReflectionDetection(boolean enableReflectionDetection) {
        this.enableReflectionDetection = enableReflectionDetection;
    }
    
    public boolean isEnableInjectionDetection() {
        return enableInjectionDetection;
    }
    
    public void setEnableInjectionDetection(boolean enableInjectionDetection) {
        this.enableInjectionDetection = enableInjectionDetection;
    }
    
    public boolean isEnableDataTheftDetection() {
        return enableDataTheftDetection;
    }
    
    public void setEnableDataTheftDetection(boolean enableDataTheftDetection) {
        this.enableDataTheftDetection = enableDataTheftDetection;
    }
    
    public boolean isEnableRansomwareDetection() {
        return enableRansomwareDetection;
    }
    
    public void setEnableRansomwareDetection(boolean enableRansomwareDetection) {
        this.enableRansomwareDetection = enableRansomwareDetection;
    }
    
    public boolean isUseAdvancedDetection() {
        return useAdvancedDetection;
    }
    
    public void setUseAdvancedDetection(boolean useAdvancedDetection) {
        this.useAdvancedDetection = useAdvancedDetection;
    }
    
    public boolean isHybridMode() {
        return hybridMode;
    }
    
    public void setHybridMode(boolean hybridMode) {
        this.hybridMode = hybridMode;
    }
    
    public String getMlClassifierType() {
        return mlClassifierType;
    }
    
    public void setMlClassifierType(String mlClassifierType) {
        this.mlClassifierType = mlClassifierType;
    }
    
    public List<CustomRule> getCustomRules() {
        return customRules;
    }
    
    public void setCustomRules(List<CustomRule> customRules) {
        this.customRules = customRules;
    }
    
    public void addCustomRule(CustomRule rule) {
        this.customRules.add(rule);
    }
    
    // Configuration metadata getters and setters
    public String getRuleName() {
        return ruleName;
    }
    
    public void setRuleName(String ruleName) {
        this.ruleName = ruleName;
    }
    
    public String getRuleDescription() {
        return ruleDescription;
    }
    
    public void setRuleDescription(String ruleDescription) {
        this.ruleDescription = ruleDescription;
    }
    
    public String getConfigVersion() {
        return configVersion;
    }
    
    public void setConfigVersion(String configVersion) {
        this.configVersion = configVersion;
    }
    
    public String getConfigDescription() {
        return configDescription;
    }
    
    public void setConfigDescription(String configDescription) {
        this.configDescription = configDescription;
    }
    
    public List<String> getApplicableEnvironments() {
        return applicableEnvironments;
    }
    
    public void setApplicableEnvironments(List<String> applicableEnvironments) {
        this.applicableEnvironments = applicableEnvironments;
    }
    
    public MaintenanceInfo getMaintenance() {
        return maintenance;
    }
    
    public void setMaintenance(MaintenanceInfo maintenance) {
        this.maintenance = maintenance;
    }
    
    public static RuleConfiguration getDefaultConfig() {
        return DEFAULT_CONFIG;
    }
    
    // 性能配置相关方法
    public int getThreadPoolSize() {
        return 10; // 默认线程池大小
    }
    
    public void setThreadPoolSize(int threadPoolSize) {
        // 线程池大小设置逻辑
    }
    
    public long getTimeoutMs() {
        return 5000; // 默认超时时间5秒
    }
    
    public void setTimeoutMs(long timeoutMs) {
        // 超时时间设置逻辑
    }
    
    public int getBatchSize() {
        return 100; // 默认批处理大小
    }
    
    public void setBatchSize(int batchSize) {
        // 批处理大小设置逻辑
    }
    
    // 告警配置相关方法
    public String getAlertLevel() {
        return "medium"; // 默认告警级别
    }
    
    public void setAlertLevel(String alertLevel) {
        // 告警级别设置逻辑
    }
    
    public int getAlertThreshold() {
        return 50; // 默认告警阈值
    }
    
    public void setAlertThreshold(int alertThreshold) {
        // 告警阈值设置逻辑
    }
    
    public int getNotificationInterval() {
        return 300; // 默认通知间隔5分钟
    }
    
    public void setNotificationInterval(int notificationInterval) {
        // 通知间隔设置逻辑
    }
    
    public int getMaxAlertsPerHour() {
        return 100; // 默认每小时最大告警次数
    }
    
    public void setMaxAlertsPerHour(int maxAlertsPerHour) {
        // 最大告警次数设置逻辑
    }
}