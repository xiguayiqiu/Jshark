package com.Jshark.config.loader;

import com.Jshark.config.RuleConfiguration;
import com.Jshark.config.validation.ConfigValidator;
import org.yaml.snakeyaml.Yaml;

import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

/**
 * YAML配置文件加载器
 * 
 * <p>支持从YAML文件加载网络安全威胁检测配置。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class YamlConfigLoader extends AbstractConfigLoader {
    
    private static final String[] SUPPORTED_EXTENSIONS = {".yaml", ".yml"};
    
    /**
     * 默认构造函数
     */
    public YamlConfigLoader() {
        super();
    }
    
    /**
     * 构造函数，指定验证器
     * 
     * @param validator 配置验证器
     */
    public YamlConfigLoader(ConfigValidator validator) {
        super(validator);
    }
    
    @Override
    public boolean supports(String configPath) {
        if (configPath == null || configPath.trim().isEmpty()) {
            return false;
        }
        
        String lowerPath = configPath.toLowerCase();
        for (String ext : SUPPORTED_EXTENSIONS) {
            if (lowerPath.endsWith(ext)) {
                return true;
            }
        }
        
        // 检查文件内容是否为YAML格式
        return isYamlContent(configPath);
    }
    
    @Override
    public String getName() {
        return "YAML配置加载器";
    }
    
    @Override
    public String getDescription() {
        return "支持从YAML文件加载网络安全威胁检测配置";
    }
    
    @Override
    protected RuleConfiguration doLoad(String configPath) throws Exception {
        Path path = Paths.get(configPath);
        
        // 检查文件是否存在
        if (!Files.exists(path)) {
            throw new FileNotFoundException("配置文件不存在: " + configPath);
        }
        
        // 检查文件是否可读
        if (!Files.isReadable(path)) {
            throw new ConfigLoadException("配置文件不可读: " + configPath, 
                configPath, ConfigLoadException.ErrorType.IO_ERROR);
        }
        
        // 创建YAML解析器
        Yaml yaml = createYamlParser();
        
        // 加载配置 - 使用UTF-8编码读取文件，避免字符编码问题
        try (InputStream inputStream = Files.newInputStream(path, java.nio.file.StandardOpenOption.READ)) {
            RuleConfiguration config = yaml.loadAs(inputStream, RuleConfiguration.class);
            
            if (config == null) {
                throw new ConfigLoadException("YAML文件内容为空或格式错误: " + configPath,
                    configPath, ConfigLoadException.ErrorType.PARSE_ERROR);
            }
            
            return config;
        }
    }
    
    /**
     * 创建YAML解析器
     * 
     * @return YAML解析器实例
     */
    private Yaml createYamlParser() {
        return new Yaml();
    }
    
    /**
     * 检查文件内容是否为YAML格式
     * 
     * @param configPath 配置路径
     * @return 是否为YAML格式
     */
    private boolean isYamlContent(String configPath) {
        try {
            Path path = Paths.get(configPath);
            if (!Files.exists(path) || !Files.isRegularFile(path)) {
                return false;
            }
            
            // 读取文件前几行检查YAML特征
            String content = Files.readString(path);
            return content.trim().startsWith("---") || 
                   content.contains(": ") || 
                   content.contains("- ");
                    
        } catch (Exception e) {
            return false;
        }
    }
    
    /**
     * 从输入流加载配置
     * 
     * @param inputStream 输入流
     * @return 配置对象
     * @throws ConfigLoadException 配置加载异常
     */
    public RuleConfiguration loadFromStream(InputStream inputStream) throws ConfigLoadException {
        try {
            Yaml yaml = createYamlParser();
            RuleConfiguration config = yaml.loadAs(inputStream, RuleConfiguration.class);
            
            if (config == null) {
                throw new ConfigLoadException("YAML流内容为空或格式错误",
                    null, ConfigLoadException.ErrorType.PARSE_ERROR);
            }
            
            // 验证配置
            if (validator != null) {
                validator.validate(config);
            }
            
            return config;
            
        } catch (Exception e) {
            throw new ConfigLoadException("从流加载配置失败: " + e.getMessage(), e);
        }
    }
    
    /**
     * 从字符串内容加载配置
     * 
     * @param yamlContent YAML内容字符串
     * @return 配置对象
     * @throws ConfigLoadException 配置加载异常
     */
    public RuleConfiguration loadFromString(String yamlContent) throws ConfigLoadException {
        try {
            Yaml yaml = createYamlParser();
            RuleConfiguration config = yaml.loadAs(yamlContent, RuleConfiguration.class);
            
            if (config == null) {
                throw new ConfigLoadException("YAML字符串内容为空或格式错误",
                    null, ConfigLoadException.ErrorType.PARSE_ERROR);
            }
            
            // 验证配置
            if (validator != null) {
                validator.validate(config);
            }
            
            return config;
            
        } catch (Exception e) {
            throw new ConfigLoadException("从字符串加载配置失败: " + e.getMessage(), e);
        }
    }
}