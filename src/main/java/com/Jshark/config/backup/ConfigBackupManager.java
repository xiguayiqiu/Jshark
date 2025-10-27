package com.Jshark.config.backup;

import com.Jshark.config.RuleConfiguration;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import java.util.zip.ZipOutputStream;
import java.util.logging.Logger;

/**
 * 配置备份管理器
 * 
 * <p>管理配置文件的备份和恢复操作，支持自动备份、版本管理和灾难恢复。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigBackupManager {
    
    private static final Logger logger = Logger.getLogger(ConfigBackupManager.class.getName());
    
    private final String backupDirectory;
    private final int maxBackupCount;
    private final ObjectMapper yamlMapper;
    private final ObjectMapper jsonMapper;
    
    /**
     * 构造函数
     * 
     * @param backupDirectory 备份目录路径
     * @param maxBackupCount 最大备份数量
     */
    public ConfigBackupManager(String backupDirectory, int maxBackupCount) {
        this.backupDirectory = backupDirectory;
        this.maxBackupCount = maxBackupCount;
        this.yamlMapper = new ObjectMapper(new YAMLFactory());
        this.jsonMapper = new ObjectMapper();
        
        // 确保备份目录存在
        ensureBackupDirectory();
    }
    
    /**
     * 创建配置备份
     * 
     * @param config 配置对象
     * @param description 备份描述
     * @return 备份文件路径
     * @throws ConfigBackupException 备份失败
     */
    public String createBackup(RuleConfiguration config, String description) throws ConfigBackupException {
        try {
            // 生成备份文件名
            String timestamp = new SimpleDateFormat("yyyyMMdd_HHmmss").format(new Date());
            String backupFileName = String.format("config_backup_%s_%s.zip", timestamp, 
                description.replaceAll("[^a-zA-Z0-9_-]", "_"));
            
            String backupFilePath = Paths.get(backupDirectory, backupFileName).toString();
            
            // 创建备份文件
            createBackupArchive(config, description, backupFilePath);
            
            // 清理旧备份
            cleanupOldBackups();
            
            logger.info("配置备份创建成功: " + backupFilePath);
            return backupFilePath;
            
        } catch (Exception e) {
            throw new ConfigBackupException("配置备份创建失败", e);
        }
    }
    
    /**
     * 从备份文件恢复配置
     * 
     * @param backupFilePath 备份文件路径
     * @return 恢复的配置对象
     * @throws ConfigBackupException 恢复失败
     */
    public RuleConfiguration restoreFromBackup(String backupFilePath) throws ConfigBackupException {
        try {
            // 验证备份文件
            if (!isValidBackupFile(backupFilePath)) {
                throw new ConfigBackupException("无效的备份文件: " + backupFilePath);
            }
            
            // 提取备份文件
            return extractBackupArchive(backupFilePath);
            
        } catch (Exception e) {
            throw new ConfigBackupException("配置恢复失败", e);
        }
    }
    
    /**
     * 自动备份配置
     * 
     * @param config 配置对象
     * @return 备份文件路径
     * @throws ConfigBackupException 备份失败
     */
    public String autoBackup(RuleConfiguration config) throws ConfigBackupException {
        String description = "auto_backup_" + new SimpleDateFormat("yyyyMMdd").format(new Date());
        return createBackup(config, description);
    }
    
    /**
     * 获取备份列表
     * 
     * @return 备份文件信息列表
     */
    public List<BackupInfo> getBackupList() {
        List<BackupInfo> backupList = new ArrayList<>();
        
        try {
            File backupDir = new File(backupDirectory);
            File[] backupFiles = backupDir.listFiles((dir, name) -> name.endsWith(".zip"));
            
            if (backupFiles != null) {
                for (File backupFile : backupFiles) {
                    BackupInfo info = extractBackupInfo(backupFile.getPath());
                    if (info != null) {
                        backupList.add(info);
                    }
                }
            }
            
            // 按时间倒序排序
            backupList.sort((a, b) -> b.getTimestamp().compareTo(a.getTimestamp()));
            
        } catch (Exception e) {
            logger.warning("获取备份列表失败: " + e.getMessage());
        }
        
        return backupList;
    }
    
    /**
     * 验证备份文件
     * 
     * @param backupFilePath 备份文件路径
     * @return 是否有效
     */
    public boolean isValidBackupFile(String backupFilePath) {
        try {
            File backupFile = new File(backupFilePath);
            if (!backupFile.exists() || !backupFile.isFile()) {
                return false;
            }
            
            // 检查文件头
            try (ZipInputStream zis = new ZipInputStream(new FileInputStream(backupFile))) {
                ZipEntry entry = zis.getNextEntry();
                return entry != null && entry.getName().equals("config.yaml");
            }
            
        } catch (Exception e) {
            return false;
        }
    }
    
    /**
     * 删除指定备份
     * 
     * @param backupFilePath 备份文件路径
     * @return 是否删除成功
     */
    public boolean deleteBackup(String backupFilePath) {
        try {
            File backupFile = new File(backupFilePath);
            if (backupFile.exists()) {
                boolean deleted = backupFile.delete();
                if (deleted) {
                    logger.info("备份文件已删除: " + backupFilePath);
                }
                return deleted;
            }
            return false;
        } catch (Exception e) {
            logger.warning("删除备份文件失败: " + backupFilePath + " - " + e.getMessage());
            return false;
        }
    }
    
    /**
     * 获取备份统计信息
     * 
     * @return 备份统计信息
     */
    public BackupStats getBackupStats() {
        List<BackupInfo> backupList = getBackupList();
        long totalSize = 0;
        
        for (BackupInfo info : backupList) {
            totalSize += info.getFileSize();
        }
        
        return new BackupStats(backupList.size(), totalSize, maxBackupCount);
    }
    
    // 私有辅助方法
    
    private void ensureBackupDirectory() {
        try {
            Path backupPath = Paths.get(backupDirectory);
            if (!Files.exists(backupPath)) {
                Files.createDirectories(backupPath);
                logger.info("备份目录创建成功: " + backupDirectory);
            }
        } catch (IOException e) {
            logger.severe("创建备份目录失败: " + backupDirectory + " - " + e.getMessage());
        }
    }
    
    private void createBackupArchive(RuleConfiguration config, String description, String backupFilePath) throws IOException {
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(backupFilePath))) {
            // 添加配置文件
            ZipEntry configEntry = new ZipEntry("config.yaml");
            zos.putNextEntry(configEntry);
            yamlMapper.writeValue(zos, config);
            zos.closeEntry();
            
            // 添加备份元数据
            ZipEntry metadataEntry = new ZipEntry("backup_metadata.json");
            zos.putNextEntry(metadataEntry);
            
            Map<String, Object> metadata = new HashMap<>();
            metadata.put("timestamp", new Date().getTime());
            metadata.put("description", description);
            metadata.put("version", "1.0");
            metadata.put("config_type", "RuleConfiguration");
            
            jsonMapper.writeValue(zos, metadata);
            zos.closeEntry();
        }
    }
    
    private RuleConfiguration extractBackupArchive(String backupFilePath) throws IOException {
        try (ZipInputStream zis = new ZipInputStream(new FileInputStream(backupFilePath))) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                if (entry.getName().equals("config.yaml")) {
                    return yamlMapper.readValue(zis, RuleConfiguration.class);
                }
                zis.closeEntry();
            }
            throw new IOException("备份文件中未找到配置文件");
        }
    }
    
    private BackupInfo extractBackupInfo(String backupFilePath) {
        try {
            File backupFile = new File(backupFilePath);
            if (!backupFile.exists()) {
                return null;
            }
            
            try (ZipInputStream zis = new ZipInputStream(new FileInputStream(backupFile))) {
                ZipEntry entry;
                while ((entry = zis.getNextEntry()) != null) {
                    if (entry.getName().equals("backup_metadata.json")) {
                        @SuppressWarnings("unchecked")
                        Map<String, Object> metadata = jsonMapper.readValue(zis, Map.class);
                        
                        BackupInfo info = new BackupInfo();
                        info.setFilePath(backupFilePath);
                        info.setFileSize(backupFile.length());
                        info.setTimestamp(new Date((Long) metadata.get("timestamp")));
                        info.setDescription((String) metadata.get("description"));
                        info.setVersion((String) metadata.get("version"));
                        
                        return info;
                    }
                    zis.closeEntry();
                }
            }
        } catch (Exception e) {
            logger.warning("提取备份信息失败: " + backupFilePath + " - " + e.getMessage());
        }
        
        return null;
    }
    
    private void cleanupOldBackups() {
        try {
            List<BackupInfo> backupList = getBackupList();
            if (backupList.size() > maxBackupCount) {
                // 按时间排序，保留最新的maxBackupCount个备份
                backupList.sort((a, b) -> b.getTimestamp().compareTo(a.getTimestamp()));
                
                for (int i = maxBackupCount; i < backupList.size(); i++) {
                    BackupInfo oldBackup = backupList.get(i);
                    deleteBackup(oldBackup.getFilePath());
                }
            }
        } catch (Exception e) {
            logger.warning("清理旧备份失败: " + e.getMessage());
        }
    }
    
    /**
     * 备份信息类
     */
    public static class BackupInfo {
        private String filePath;
        private long fileSize;
        private Date timestamp;
        private String description;
        private String version;
        
        // getters and setters
        public String getFilePath() { return filePath; }
        public void setFilePath(String filePath) { this.filePath = filePath; }
        
        public long getFileSize() { return fileSize; }
        public void setFileSize(long fileSize) { this.fileSize = fileSize; }
        
        public Date getTimestamp() { return timestamp; }
        public void setTimestamp(Date timestamp) { this.timestamp = timestamp; }
        
        public String getDescription() { return description; }
        public void setDescription(String description) { this.description = description; }
        
        public String getVersion() { return version; }
        public void setVersion(String version) { this.version = version; }
        
        @Override
        public String toString() {
            return String.format("BackupInfo{filePath='%s', fileSize=%d, timestamp=%s, description='%s', version='%s'}",
                filePath, fileSize, timestamp, description, version);
        }
    }
    
    /**
     * 备份统计信息类
     */
    public static class BackupStats {
        private final int backupCount;
        private final long totalSize;
        private final int maxBackupCount;
        
        public BackupStats(int backupCount, long totalSize, int maxBackupCount) {
            this.backupCount = backupCount;
            this.totalSize = totalSize;
            this.maxBackupCount = maxBackupCount;
        }
        
        // getters
        public int getBackupCount() { return backupCount; }
        public long getTotalSize() { return totalSize; }
        public int getMaxBackupCount() { return maxBackupCount; }
        public boolean isLimitReached() { return backupCount >= maxBackupCount; }
        
        @Override
        public String toString() {
            return String.format("BackupStats{backupCount=%d, totalSize=%d, maxBackupCount=%d, limitReached=%s}",
                backupCount, totalSize, maxBackupCount, isLimitReached());
        }
    }
}