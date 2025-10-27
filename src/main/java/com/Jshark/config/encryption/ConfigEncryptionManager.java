package com.Jshark.config.encryption;

import com.Jshark.config.RuleConfiguration;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import javax.crypto.SecretKey;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.HashMap;
import java.util.Map;
import java.util.logging.Logger;

/**
 * 配置加密管理器
 * 
 * <p>管理配置文件的加密和解密操作，支持敏感配置数据的保护。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigEncryptionManager {
    
    private static final Logger logger = Logger.getLogger(ConfigEncryptionManager.class.getName());
    
    private final SecretKey encryptionKey;
    private final ObjectMapper yamlMapper;
    private final ObjectMapper jsonMapper;
    
    // 需要加密的敏感字段
    private static final String[] SENSITIVE_FIELDS = {
        "database.password",
        "api.key",
        "ssl.keystore.password",
        "ssl.truststore.password",
        "encryption.key",
        "auth.secret",
        "jwt.secret"
    };
    
    /**
     * 构造函数
     * 
     * @param encryptionKey 加密密钥
     */
    public ConfigEncryptionManager(SecretKey encryptionKey) {
        this.encryptionKey = encryptionKey;
        this.yamlMapper = new ObjectMapper(new YAMLFactory());
        this.jsonMapper = new ObjectMapper();
    }
    
    /**
     * 从密钥文件创建加密管理器
     * 
     * @param keyFilePath 密钥文件路径
     * @return 配置加密管理器
     * @throws ConfigEncryptionException 密钥加载失败
     */
    public static ConfigEncryptionManager fromKeyFile(String keyFilePath) throws ConfigEncryptionException {
        try {
            String keyFileContent = new String(Files.readAllBytes(Paths.get(keyFilePath)));
            SecretKey key = ConfigEncryptionUtils.extractKeyFromFileContent(keyFileContent);
            return new ConfigEncryptionManager(key);
        } catch (IOException e) {
            throw new ConfigEncryptionException("密钥文件读取失败: " + keyFilePath, e);
        }
    }
    
    /**
     * 从Base64密钥字符串创建加密管理器
     * 
     * @param base64Key Base64编码的密钥
     * @return 配置加密管理器
     */
    public static ConfigEncryptionManager fromBase64Key(String base64Key) {
        SecretKey key = ConfigEncryptionUtils.loadKeyFromBase64(base64Key);
        return new ConfigEncryptionManager(key);
    }
    
    /**
     * 加密配置文件
     * 
     * @param inputConfigFile 输入配置文件路径
     * @param outputEncryptedFile 输出加密文件路径
     * @throws ConfigEncryptionException 加密失败
     */
    public void encryptConfigFile(String inputConfigFile, String outputEncryptedFile) throws ConfigEncryptionException {
        try {
            // 读取原始配置
            Map<String, Object> configMap = readConfigFile(inputConfigFile);
            
            // 加密敏感字段
            Map<String, Object> encryptedConfig = encryptSensitiveFields(configMap);
            
            // 写入加密配置
            writeEncryptedConfig(encryptedConfig, outputEncryptedFile);
            
            logger.info("配置文件加密完成: " + inputConfigFile + " -> " + outputEncryptedFile);
            
        } catch (Exception e) {
            throw new ConfigEncryptionException("配置文件加密失败", e);
        }
    }
    
    /**
     * 解密配置文件
     * 
     * @param inputEncryptedFile 输入加密文件路径
     * @param outputConfigFile 输出配置文件路径
     * @throws ConfigEncryptionException 解密失败
     */
    public void decryptConfigFile(String inputEncryptedFile, String outputConfigFile) throws ConfigEncryptionException {
        try {
            // 读取加密配置
            Map<String, Object> encryptedConfig = readEncryptedConfig(inputEncryptedFile);
            
            // 解密敏感字段
            Map<String, Object> decryptedConfig = decryptSensitiveFields(encryptedConfig);
            
            // 写入解密配置
            writeConfigFile(decryptedConfig, outputConfigFile);
            
            logger.info("配置文件解密完成: " + inputEncryptedFile + " -> " + outputConfigFile);
            
        } catch (Exception e) {
            throw new ConfigEncryptionException("配置文件解密失败", e);
        }
    }
    
    /**
     * 在内存中加密配置对象
     * 
     * @param config 配置对象
     * @return 加密后的配置对象
     * @throws ConfigEncryptionException 加密失败
     */
    public RuleConfiguration encryptConfiguration(RuleConfiguration config) throws ConfigEncryptionException {
        try {
            // 将配置对象转换为Map进行加密
            String configJson = jsonMapper.writeValueAsString(config);
            Map<String, Object> configMap = jsonMapper.readValue(configJson, new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
            
            // 加密敏感字段
            Map<String, Object> encryptedMap = encryptSensitiveFields(configMap);
            
            // 转换回配置对象
            String encryptedJson = jsonMapper.writeValueAsString(encryptedMap);
            return jsonMapper.readValue(encryptedJson, RuleConfiguration.class);
            
        } catch (Exception e) {
            throw new ConfigEncryptionException("配置对象加密失败", e);
        }
    }
    
    /**
     * 在内存中解密配置对象
     * 
     * @param encryptedConfig 加密的配置对象
     * @return 解密后的配置对象
     * @throws ConfigEncryptionException 解密失败
     */
    public RuleConfiguration decryptConfiguration(RuleConfiguration encryptedConfig) throws ConfigEncryptionException {
        try {
            // 将配置对象转换为Map进行解密
            String configJson = jsonMapper.writeValueAsString(encryptedConfig);
            Map<String, Object> configMap = jsonMapper.readValue(configJson, new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
            
            // 解密敏感字段
            Map<String, Object> decryptedMap = decryptSensitiveFields(configMap);
            
            // 转换回配置对象
            String decryptedJson = jsonMapper.writeValueAsString(decryptedMap);
            return jsonMapper.readValue(decryptedJson, RuleConfiguration.class);
            
        } catch (Exception e) {
            throw new ConfigEncryptionException("配置对象解密失败", e);
        }
    }
    
    /**
     * 检查文件是否为加密配置
     * 
     * @param filePath 文件路径
     * @return 是否为加密配置
     */
    public boolean isEncryptedConfig(String filePath) {
        try {
            Map<String, Object> config = readConfigFile(filePath);
            return config.containsKey("_encrypted") && 
                   Boolean.TRUE.equals(config.get("_encrypted"));
        } catch (Exception e) {
            return false;
        }
    }
    
    /**
     * 创建备份密钥文件
     * 
     * @param backupPath 备份文件路径
     * @throws ConfigEncryptionException 备份失败
     */
    public void backupKeyFile(String backupPath) throws ConfigEncryptionException {
        try {
            String keyContent = ConfigEncryptionUtils.generateKeyFileContent();
            Files.write(Paths.get(backupPath), keyContent.getBytes());
            logger.info("密钥文件备份完成: " + backupPath);
        } catch (IOException e) {
            throw new ConfigEncryptionException("密钥文件备份失败", e);
        }
    }
    
    // 私有辅助方法
    
    private Map<String, Object> readConfigFile(String filePath) throws IOException {
        if (filePath.toLowerCase().endsWith(".yaml") || filePath.toLowerCase().endsWith(".yml")) {
            return yamlMapper.readValue(new File(filePath), new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
        } else {
            return jsonMapper.readValue(new File(filePath), new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() {});
        }
    }
    
    private void writeConfigFile(Map<String, Object> config, String filePath) throws IOException {
        if (filePath.toLowerCase().endsWith(".yaml") || filePath.toLowerCase().endsWith(".yml")) {
            yamlMapper.writeValue(new File(filePath), config);
        } else {
            jsonMapper.writeValue(new File(filePath), config);
        }
    }
    
    private Map<String, Object> encryptSensitiveFields(Map<String, Object> config) throws ConfigEncryptionException {
        Map<String, Object> encryptedConfig = new HashMap<>(config);
        
        for (String field : SENSITIVE_FIELDS) {
            if (config.containsKey(field) && config.get(field) != null) {
                String value = config.get(field).toString();
                if (!value.trim().isEmpty()) {
                    String encryptedValue = ConfigEncryptionUtils.encrypt(value, encryptionKey);
                    encryptedConfig.put(field + ".encrypted", encryptedValue);
                    encryptedConfig.remove(field); // 移除原始值
                }
            }
        }
        
        // 标记为加密配置
        encryptedConfig.put("_encrypted", true);
        encryptedConfig.put("_encryption_timestamp", System.currentTimeMillis());
        
        return encryptedConfig;
    }
    
    private Map<String, Object> decryptSensitiveFields(Map<String, Object> encryptedConfig) throws ConfigEncryptionException {
        Map<String, Object> decryptedConfig = new HashMap<>(encryptedConfig);
        
        for (String field : SENSITIVE_FIELDS) {
            String encryptedField = field + ".encrypted";
            if (encryptedConfig.containsKey(encryptedField) && encryptedConfig.get(encryptedField) != null) {
                String encryptedValue = encryptedConfig.get(encryptedField).toString();
                if (ConfigEncryptionUtils.isValidEncryptedData(encryptedValue)) {
                    String decryptedValue = ConfigEncryptionUtils.decrypt(encryptedValue, encryptionKey);
                    decryptedConfig.put(field, decryptedValue);
                    decryptedConfig.remove(encryptedField); // 移除加密值
                }
            }
        }
        
        // 移除加密标记
        decryptedConfig.remove("_encrypted");
        decryptedConfig.remove("_encryption_timestamp");
        
        return decryptedConfig;
    }
    
    private Map<String, Object> readEncryptedConfig(String filePath) throws IOException {
        return readConfigFile(filePath);
    }
    
    private void writeEncryptedConfig(Map<String, Object> config, String filePath) throws IOException {
        writeConfigFile(config, filePath);
    }
}