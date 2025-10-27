package com.Jshark.config.encryption;

import com.Jshark.RuleEngineThreatDetector;
import com.Jshark.config.RuleConfiguration;

import javax.crypto.SecretKey;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.logging.Logger;

/**
 * 配置加密功能演示类
 * 
 * <p>展示如何使用配置加密功能保护敏感配置数据。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigEncryptionDemo {
    
    private static final Logger logger = Logger.getLogger(ConfigEncryptionDemo.class.getName());
    
    /**
     * 演示配置加密功能
     */
    public static void demonstrateConfigEncryption() {
        try {
            logger.info("=== 开始配置加密功能演示 ===");
            
            // 1. 创建默认配置
            RuleConfiguration config = RuleConfiguration.getDefaultConfig();
            logger.info("1. 创建默认配置成功");
            
            // 2. 创建威胁检测器
            RuleEngineThreatDetector detector = new RuleEngineThreatDetector(config);
            logger.info("2. 威胁检测器创建成功");
            
            // 3. 生成加密密钥
            SecretKey key = ConfigEncryptionUtils.generateKey();
            String base64Key = ConfigEncryptionUtils.saveKeyToBase64(key);
            logger.info("3. 加密密钥生成成功");
            
            // 4. 设置加密管理器
            detector.loadEncryptionManagerFromBase64Key(base64Key);
            logger.info("4. 配置加密管理器设置成功");
            
            // 5. 显示加密前状态
            String statusBefore = detector.getEncryptionStatusReport();
            logger.info("5. 加密前状态:\n" + statusBefore);
            
            // 6. 加密配置
            detector.encryptConfiguration();
            logger.info("6. 配置加密完成");
            
            // 7. 显示加密后状态
            String statusAfter = detector.getEncryptionStatusReport();
            logger.info("7. 加密后状态:\n" + statusAfter);
            
            // 8. 验证配置
            boolean isValid = detector.validateConfigWithResult();
            logger.info("8. 配置验证结果: " + (isValid ? "通过" : "失败"));
            
            // 9. 解密配置
            detector.decryptConfiguration();
            logger.info("9. 配置解密完成");
            
            // 10. 显示解密后状态
            String statusFinal = detector.getEncryptionStatusReport();
            logger.info("10. 解密后状态:\n" + statusFinal);
            
            logger.info("=== 配置加密功能演示完成 ===");
            
        } catch (Exception e) {
            logger.severe("配置加密演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 演示配置文件加密功能
     */
    public static void demonstrateFileEncryption() {
        try {
            logger.info("=== 开始配置文件加密功能演示 ===");
            
            // 1. 创建临时目录
            String tempDir = System.getProperty("java.io.tmpdir") + "jshark_demo/";
            Files.createDirectories(Paths.get(tempDir));
            logger.info("1. 临时目录创建成功: " + tempDir);
            
            // 2. 生成密钥文件
            String keyFileContent = ConfigEncryptionUtils.generateKeyFileContent();
            String keyFilePath = tempDir + "encryption.key";
            Files.write(Paths.get(keyFilePath), keyFileContent.getBytes());
            logger.info("2. 密钥文件生成成功: " + keyFilePath);
            
            // 3. 创建配置管理器
            ConfigEncryptionManager manager = ConfigEncryptionManager.fromKeyFile(keyFilePath);
            logger.info("3. 配置加密管理器创建成功");
            
            // 4. 创建示例配置文件
            String configFilePath = tempDir + "config.yaml";
            String configContent = createSampleConfig();
            Files.write(Paths.get(configFilePath), configContent.getBytes());
            logger.info("4. 示例配置文件创建成功: " + configFilePath);
            
            // 5. 加密配置文件
            String encryptedFilePath = tempDir + "config_encrypted.yaml";
            manager.encryptConfigFile(configFilePath, encryptedFilePath);
            logger.info("5. 配置文件加密完成: " + encryptedFilePath);
            
            // 6. 检查加密文件
            boolean isEncrypted = manager.isEncryptedConfig(encryptedFilePath);
            logger.info("6. 加密文件验证: " + (isEncrypted ? "已加密" : "未加密"));
            
            // 7. 解密配置文件
            String decryptedFilePath = tempDir + "config_decrypted.yaml";
            manager.decryptConfigFile(encryptedFilePath, decryptedFilePath);
            logger.info("7. 配置文件解密完成: " + decryptedFilePath);
            
            // 8. 验证解密文件
            boolean isDecrypted = !manager.isEncryptedConfig(decryptedFilePath);
            logger.info("8. 解密文件验证: " + (isDecrypted ? "已解密" : "未解密"));
            
            // 9. 显示文件内容对比
            String originalContent = new String(Files.readAllBytes(Paths.get(configFilePath)));
            String encryptedContent = new String(Files.readAllBytes(Paths.get(encryptedFilePath)));
            String decryptedContent = new String(Files.readAllBytes(Paths.get(decryptedFilePath)));
            
            logger.info("9. 文件内容对比:");
            logger.info("   原始文件大小: " + originalContent.length() + " 字节");
            logger.info("   加密文件大小: " + encryptedContent.length() + " 字节");
            logger.info("   解密文件大小: " + decryptedContent.length() + " 字节");
            logger.info("   原始与解密内容一致: " + originalContent.equals(decryptedContent));
            
            // 10. 清理临时文件
            Files.deleteIfExists(Paths.get(keyFilePath));
            Files.deleteIfExists(Paths.get(configFilePath));
            Files.deleteIfExists(Paths.get(encryptedFilePath));
            Files.deleteIfExists(Paths.get(decryptedFilePath));
            Files.deleteIfExists(Paths.get(tempDir));
            logger.info("10. 临时文件清理完成");
            
            logger.info("=== 配置文件加密功能演示完成 ===");
            
        } catch (Exception e) {
            logger.severe("配置文件加密演示失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 创建示例配置文件内容
     */
    private static String createSampleConfig() {
        StringBuilder config = new StringBuilder();
        config.append("# Jshark 示例配置文件\n");
        config.append("database:\n");
        config.append("  host: localhost\n");
        config.append("  port: 5432\n");
        config.append("  username: admin\n");
        config.append("  password: mysecretpassword123\n");
        config.append("\n");
        config.append("api:\n");
        config.append("  key: abcdef1234567890\n");
        config.append("  secret: xyz789def456abc123\n");
        config.append("\n");
        config.append("ssl:\n");
        config.append("  keystore:\n");
        config.append("    password: keystorepass123\n");
        config.append("  truststore:\n");
        config.append("    password: truststorepass456\n");
        config.append("\n");
        config.append("security:\n");
        config.append("  jwt:\n");
        config.append("    secret: jwtsecret789xyz\n");
        config.append("  encryption:\n");
        config.append("    key: encryptionkey123456\n");
        
        return config.toString();
    }
    
    /**
     * 主方法 - 运行所有演示
     */
    public static void main(String[] args) {
        try {
            // 演示配置加密功能
            demonstrateConfigEncryption();
            
            // 演示配置文件加密功能
            demonstrateFileEncryption();
            
            logger.info("=== 所有配置加密功能演示成功完成 ===");
            
        } catch (Exception e) {
            logger.severe("演示程序执行失败: " + e.getMessage());
            e.printStackTrace();
        }
    }
}