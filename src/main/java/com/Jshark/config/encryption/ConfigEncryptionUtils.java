package com.Jshark.config.encryption;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * 配置加密工具类
 * 
 * <p>提供配置数据的加密和解密功能，使用AES-GCM算法保护敏感配置数据。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigEncryptionUtils {
    
    // 加密算法参数
    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_SIZE = 256; // AES-256
    private static final int GCM_TAG_LENGTH = 128; // GCM认证标签长度
    private static final int IV_LENGTH = 12; // GCM IV长度（推荐12字节）
    
    /**
     * 生成AES密钥
     * 
     * @return 生成的AES密钥
     * @throws ConfigEncryptionException 密钥生成失败
     */
    public static SecretKey generateKey() throws ConfigEncryptionException {
        try {
            KeyGenerator keyGenerator = KeyGenerator.getInstance(ALGORITHM);
            keyGenerator.init(KEY_SIZE);
            return keyGenerator.generateKey();
        } catch (NoSuchAlgorithmException e) {
            throw new ConfigEncryptionException("AES密钥生成失败", e);
        }
    }
    
    /**
     * 从Base64字符串加载密钥
     * 
     * @param base64Key Base64编码的密钥
     * @return 加载的密钥
     */
    public static SecretKey loadKeyFromBase64(String base64Key) {
        byte[] keyBytes = Base64.getDecoder().decode(base64Key);
        return new SecretKeySpec(keyBytes, ALGORITHM);
    }
    
    /**
     * 将密钥保存为Base64字符串
     * 
     * @param key 密钥
     * @return Base64编码的密钥字符串
     */
    public static String saveKeyToBase64(SecretKey key) {
        byte[] keyBytes = key.getEncoded();
        return Base64.getEncoder().encodeToString(keyBytes);
    }
    
    /**
     * 加密配置数据
     * 
     * @param plaintext 明文配置数据
     * @param key 加密密钥
     * @return Base64编码的加密数据（包含IV和密文）
     * @throws ConfigEncryptionException 加密失败
     */
    public static String encrypt(String plaintext, SecretKey key) throws ConfigEncryptionException {
        try {
            // 生成随机IV
            byte[] iv = new byte[IV_LENGTH];
            SecureRandom secureRandom = new SecureRandom();
            secureRandom.nextBytes(iv);
            
            // 初始化加密器
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.ENCRYPT_MODE, key, parameterSpec);
            
            // 加密数据
            byte[] plaintextBytes = plaintext.getBytes(StandardCharsets.UTF_8);
            byte[] ciphertext = cipher.doFinal(plaintextBytes);
            
            // 组合IV和密文
            byte[] encryptedData = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, encryptedData, 0, iv.length);
            System.arraycopy(ciphertext, 0, encryptedData, iv.length, ciphertext.length);
            
            return Base64.getEncoder().encodeToString(encryptedData);
            
        } catch (Exception e) {
            throw new ConfigEncryptionException("配置数据加密失败", e);
        }
    }
    
    /**
     * 解密配置数据
     * 
     * @param encryptedData Base64编码的加密数据
     * @param key 解密密钥
     * @return 解密后的明文配置数据
     * @throws ConfigEncryptionException 解密失败
     */
    public static String decrypt(String encryptedData, SecretKey key) throws ConfigEncryptionException {
        try {
            // 解码Base64数据
            byte[] encryptedBytes = Base64.getDecoder().decode(encryptedData);
            
            // 分离IV和密文
            if (encryptedBytes.length < IV_LENGTH) {
                throw new ConfigEncryptionException("加密数据格式无效");
            }
            
            byte[] iv = new byte[IV_LENGTH];
            byte[] ciphertext = new byte[encryptedBytes.length - IV_LENGTH];
            System.arraycopy(encryptedBytes, 0, iv, 0, IV_LENGTH);
            System.arraycopy(encryptedBytes, IV_LENGTH, ciphertext, 0, ciphertext.length);
            
            // 初始化解密器
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
            cipher.init(Cipher.DECRYPT_MODE, key, parameterSpec);
            
            // 解密数据
            byte[] plaintextBytes = cipher.doFinal(ciphertext);
            return new String(plaintextBytes, StandardCharsets.UTF_8);
            
        } catch (Exception e) {
            throw new ConfigEncryptionException("配置数据解密失败", e);
        }
    }
    
    /**
     * 验证加密数据格式
     * 
     * @param encryptedData 加密数据
     * @return 数据格式是否有效
     */
    public static boolean isValidEncryptedData(String encryptedData) {
        try {
            byte[] encryptedBytes = Base64.getDecoder().decode(encryptedData);
            return encryptedBytes.length >= IV_LENGTH;
        } catch (Exception e) {
            return false;
        }
    }
    
    /**
     * 生成安全的随机密钥文件内容
     * 
     * @return 包含密钥信息的字符串
     * @throws ConfigEncryptionException 密钥生成失败
     */
    public static String generateKeyFileContent() throws ConfigEncryptionException {
        SecretKey key = generateKey();
        String base64Key = saveKeyToBase64(key);
        
        StringBuilder content = new StringBuilder();
        content.append("# Jshark配置加密密钥文件\n");
        content.append("# 请妥善保管此文件，不要泄露给未经授权的人员\n");
        content.append("# 生成时间: ").append(java.time.LocalDateTime.now()).append("\n\n");
        content.append("ENCRYPTION_KEY=").append(base64Key).append("\n");
        
        return content.toString();
    }
    
    /**
     * 从密钥文件内容中提取密钥
     * 
     * @param keyFileContent 密钥文件内容
     * @return 提取的密钥
     * @throws ConfigEncryptionException 密钥提取失败
     */
    public static SecretKey extractKeyFromFileContent(String keyFileContent) throws ConfigEncryptionException {
        try {
            String[] lines = keyFileContent.split("\n");
            for (String line : lines) {
                line = line.trim();
                if (line.startsWith("ENCRYPTION_KEY=")) {
                    String base64Key = line.substring("ENCRYPTION_KEY=".length()).trim();
                    return loadKeyFromBase64(base64Key);
                }
            }
            throw new ConfigEncryptionException("密钥文件中未找到有效的ENCRYPTION_KEY");
        } catch (Exception e) {
            throw new ConfigEncryptionException("密钥提取失败", e);
        }
    }
}