package com.Jshark.config.audit;

import com.Jshark.config.RuleConfiguration;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

/**
 * 配置审计管理器类
 * 负责记录配置变更的审计日志
 */
public class ConfigAuditManager {
    
    private final String auditDirectory;
    private final int maxLogFiles;
    private final ObjectMapper objectMapper;
    private final ConcurrentMap<String, List<AuditRecord>> inMemoryCache;
    
    /**
     * 审计记录类
     */
    public static class AuditRecord {
        private String timestamp;
        private String operation;
        private String user;
        private String target;
        private String oldValue;
        private String newValue;
        private String details;
        private boolean success;
        
        public AuditRecord() {}
        
        public AuditRecord(String operation, String user, String target, String oldValue, String newValue, String details, boolean success) {
            this.timestamp = LocalDateTime.now().format(DateTimeFormatter.ISO_LOCAL_DATE_TIME);
            this.operation = operation;
            this.user = user;
            this.target = target;
            this.oldValue = oldValue;
            this.newValue = newValue;
            this.details = details;
            this.success = success;
        }
        
        // Getter and Setter methods
        public String getTimestamp() { return timestamp; }
        public void setTimestamp(String timestamp) { this.timestamp = timestamp; }
        
        public String getOperation() { return operation; }
        public void setOperation(String operation) { this.operation = operation; }
        
        public String getUser() { return user; }
        public void setUser(String user) { this.user = user; }
        
        public String getTarget() { return target; }
        public void setTarget(String target) { this.target = target; }
        
        public String getOldValue() { return oldValue; }
        public void setOldValue(String oldValue) { this.oldValue = oldValue; }
        
        public String getNewValue() { return newValue; }
        public void setNewValue(String newValue) { this.newValue = newValue; }
        
        public String getDetails() { return details; }
        public void setDetails(String details) { this.details = details; }
        
        public boolean isSuccess() { return success; }
        public void setSuccess(boolean success) { this.success = success; }
        
        @Override
        public String toString() {
            return String.format("[%s] %s - %s - %s - %s -> %s", 
                timestamp, operation, user, target, oldValue, newValue);
        }
    }
    
    /**
     * 审计统计信息类
     */
    public static class AuditStats {
        private int totalRecords;
        private int successfulOperations;
        private int failedOperations;
        private LocalDateTime firstRecordTime;
        private LocalDateTime lastRecordTime;
        
        public AuditStats() {}
        
        public AuditStats(int totalRecords, int successfulOperations, int failedOperations, 
                         LocalDateTime firstRecordTime, LocalDateTime lastRecordTime) {
            this.totalRecords = totalRecords;
            this.successfulOperations = successfulOperations;
            this.failedOperations = failedOperations;
            this.firstRecordTime = firstRecordTime;
            this.lastRecordTime = lastRecordTime;
        }
        
        // Getter methods
        public int getTotalRecords() { return totalRecords; }
        public int getSuccessfulOperations() { return successfulOperations; }
        public int getFailedOperations() { return failedOperations; }
        public LocalDateTime getFirstRecordTime() { return firstRecordTime; }
        public LocalDateTime getLastRecordTime() { return lastRecordTime; }
        
        public double getSuccessRate() {
            return totalRecords > 0 ? (double) successfulOperations / totalRecords * 100 : 0;
        }
    }
    
    /**
     * 构造函数
     */
    public ConfigAuditManager(String auditDirectory, int maxLogFiles) throws ConfigAuditException {
        this.auditDirectory = auditDirectory;
        this.maxLogFiles = maxLogFiles;
        this.inMemoryCache = new ConcurrentHashMap<>();
        
        // 初始化ObjectMapper
        this.objectMapper = new ObjectMapper();
        this.objectMapper.registerModule(new JavaTimeModule());
        this.objectMapper.disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        
        // 创建审计目录
        initializeAuditDirectory();
    }
    
    /**
     * 初始化审计目录
     */
    private void initializeAuditDirectory() throws ConfigAuditException {
        try {
            Path dirPath = Paths.get(auditDirectory);
            if (!Files.exists(dirPath)) {
                Files.createDirectories(dirPath);
            }
        } catch (IOException e) {
            throw new ConfigAuditException("无法创建审计目录: " + auditDirectory, e);
        }
    }
    
    /**
     * 记录审计日志
     */
    public void logAudit(String operation, String user, String target, String oldValue, String newValue, String details, boolean success) {
        AuditRecord record = new AuditRecord(operation, user, target, oldValue, newValue, details, success);
        
        // 添加到内存缓存
        String todayKey = LocalDateTime.now().format(DateTimeFormatter.ISO_LOCAL_DATE);
        inMemoryCache.computeIfAbsent(todayKey, k -> new ArrayList<>()).add(record);
        
        // 写入文件
        writeToFile(record);
        
        // 清理旧文件
        cleanupOldFiles();
    }
    
    /**
     * 记录配置变更审计
     */
    public void logConfigChange(String user, RuleConfiguration oldConfig, RuleConfiguration newConfig, String operation, boolean success) {
        try {
            String oldValue = objectMapper.writeValueAsString(oldConfig);
            String newValue = objectMapper.writeValueAsString(newConfig);
            String details = String.format("配置变更: %s", operation);
            
            logAudit("CONFIG_UPDATE", user, "RuleConfiguration", oldValue, newValue, details, success);
        } catch (Exception e) {
            // 如果序列化失败，记录简化信息
            logAudit("CONFIG_UPDATE", user, "RuleConfiguration", "序列化失败", "序列化失败", 
                    "配置变更序列化失败: " + e.getMessage(), false);
        }
    }
    
    /**
     * 记录配置验证审计
     */
    public void logConfigValidation(String user, RuleConfiguration config, boolean success, String validationResult) {
        try {
            String configValue = objectMapper.writeValueAsString(config);
            logAudit("CONFIG_VALIDATION", user, "RuleConfiguration", "", configValue, 
                    validationResult, success);
        } catch (Exception e) {
            logAudit("CONFIG_VALIDATION", user, "RuleConfiguration", "", "序列化失败", 
                    "配置验证序列化失败: " + e.getMessage(), false);
        }
    }
    
    /**
     * 记录配置加密审计
     */
    public void logConfigEncryption(String user, String operation, boolean success, String details) {
        logAudit("CONFIG_ENCRYPTION", user, "RuleConfiguration", "", "", details, success);
    }
    
    /**
     * 记录配置备份审计
     */
    public void logConfigBackup(String user, String operation, String backupPath, boolean success, String details) {
        logAudit("CONFIG_BACKUP", user, "RuleConfiguration", "", backupPath, details, success);
    }
    
    /**
     * 记录权限检查审计
     */
    public void logPermissionCheck(String user, String operation, String resource, boolean granted, String details) {
        String operationType = "PERMISSION_CHECK";
        String target = "PermissionResource";
        String oldValue = "";
        String newValue = granted ? "GRANTED" : "DENIED";
        
        logAudit(operationType, user, target, oldValue, newValue, details, granted);
    }
    
    /**
     * 写入审计记录到文件
     */
    private void writeToFile(AuditRecord record) {
        try {
            String today = LocalDateTime.now().format(DateTimeFormatter.ISO_LOCAL_DATE);
            String fileName = "audit_" + today + ".log";
            Path filePath = Paths.get(auditDirectory, fileName);
            
            String logEntry = objectMapper.writeValueAsString(record) + System.lineSeparator();
            
            Files.write(filePath, logEntry.getBytes(), 
                Files.exists(filePath) ? StandardOpenOption.APPEND : StandardOpenOption.CREATE);
        } catch (IOException e) {
            System.err.println("写入审计日志失败: " + e.getMessage());
        }
    }
    
    /**
     * 清理旧审计文件
     */
    private void cleanupOldFiles() {
        try {
            File auditDir = new File(auditDirectory);
            File[] logFiles = auditDir.listFiles((dir, name) -> name.startsWith("audit_") && name.endsWith(".log"));
            
            if (logFiles != null && logFiles.length > maxLogFiles) {
                // 按修改时间排序，删除最旧的文件
                java.util.Arrays.sort(logFiles, (f1, f2) -> Long.compare(f1.lastModified(), f2.lastModified()));
                
                int filesToDelete = logFiles.length - maxLogFiles;
                for (int i = 0; i < filesToDelete; i++) {
                    logFiles[i].delete();
                }
            }
        } catch (Exception e) {
            System.err.println("清理审计文件失败: " + e.getMessage());
        }
    }
    
    /**
     * 获取审计记录
     */
    public List<AuditRecord> getAuditRecords(String date) {
        List<AuditRecord> records = new ArrayList<>();
        
        // 从内存缓存获取
        if (inMemoryCache.containsKey(date)) {
            records.addAll(inMemoryCache.get(date));
        }
        
        // 从文件读取
        try {
            String fileName = "audit_" + date + ".log";
            Path filePath = Paths.get(auditDirectory, fileName);
            
            if (Files.exists(filePath)) {
                List<String> lines = Files.readAllLines(filePath);
                for (String line : lines) {
                    if (!line.trim().isEmpty()) {
                        AuditRecord record = objectMapper.readValue(line, AuditRecord.class);
                        records.add(record);
                    }
                }
            }
        } catch (IOException e) {
            System.err.println("读取审计记录失败: " + e.getMessage());
        }
        
        return records;
    }
    
    /**
     * 获取审计统计信息
     */
    public AuditStats getAuditStats() {
        int totalRecords = 0;
        int successfulOperations = 0;
        int failedOperations = 0;
        LocalDateTime firstRecordTime = null;
        LocalDateTime lastRecordTime = null;
        
        // 统计内存缓存中的记录
        for (List<AuditRecord> dayRecords : inMemoryCache.values()) {
            totalRecords += dayRecords.size();
            
            for (AuditRecord record : dayRecords) {
                if (record.isSuccess()) {
                    successfulOperations++;
                } else {
                    failedOperations++;
                }
                
                LocalDateTime recordTime = LocalDateTime.parse(record.getTimestamp());
                if (firstRecordTime == null || recordTime.isBefore(firstRecordTime)) {
                    firstRecordTime = recordTime;
                }
                if (lastRecordTime == null || recordTime.isAfter(lastRecordTime)) {
                    lastRecordTime = recordTime;
                }
            }
        }
        
        return new AuditStats(totalRecords, successfulOperations, failedOperations, firstRecordTime, lastRecordTime);
    }
    
    /**
     * 搜索审计记录
     */
    public List<AuditRecord> searchAuditRecords(String operation, String user, boolean success, int maxResults) {
        List<AuditRecord> results = new ArrayList<>();
        
        for (List<AuditRecord> dayRecords : inMemoryCache.values()) {
            for (AuditRecord record : dayRecords) {
                boolean matches = true;
                
                if (operation != null && !operation.isEmpty() && !record.getOperation().equals(operation)) {
                    matches = false;
                }
                if (user != null && !user.isEmpty() && !record.getUser().equals(user)) {
                    matches = false;
                }
                if (record.isSuccess() != success) {
                    matches = false;
                }
                
                if (matches) {
                    results.add(record);
                    if (results.size() >= maxResults) {
                        return results;
                    }
                }
            }
        }
        
        return results;
    }
    
    /**
     * 生成审计报告
     */
    public String generateAuditReport() {
        AuditStats stats = getAuditStats();
        StringBuilder report = new StringBuilder();
        
        report.append("=== 配置审计报告 ===\n");
        report.append("审计目录: ").append(auditDirectory).append("\n");
        report.append("总记录数: ").append(stats.getTotalRecords()).append("\n");
        report.append("成功操作: ").append(stats.getSuccessfulOperations()).append("\n");
        report.append("失败操作: ").append(stats.getFailedOperations()).append("\n");
        report.append("成功率: ").append(String.format("%.2f%%", stats.getSuccessRate())).append("\n");
        
        if (stats.getFirstRecordTime() != null) {
            report.append("最早记录: ").append(stats.getFirstRecordTime()).append("\n");
        }
        if (stats.getLastRecordTime() != null) {
            report.append("最新记录: ").append(stats.getLastRecordTime()).append("\n");
        }
        
        return report.toString();
    }
}