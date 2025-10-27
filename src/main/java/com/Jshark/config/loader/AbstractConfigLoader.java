package com.Jshark.config.loader;

import com.Jshark.config.RuleConfiguration;
import com.Jshark.config.validation.ConfigValidator;

import java.util.logging.Logger;

/**
 * 抽象配置加载器
 * 
 * <p>提供配置加载的通用实现，包括验证和日志记录功能。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public abstract class AbstractConfigLoader implements ConfigLoader {
    
    protected static final Logger logger = Logger.getLogger(AbstractConfigLoader.class.getName());
    
    protected ConfigValidator validator;
    
    /**
     * 构造函数
     */
    public AbstractConfigLoader() {
        this.validator = new ConfigValidator();
    }
    
    /**
     * 构造函数，指定验证器
     * 
     * @param validator 配置验证器
     */
    public AbstractConfigLoader(ConfigValidator validator) {
        this.validator = validator;
    }
    
    /**
     * 加载并验证配置
     * 
     * @param configPath 配置路径
     * @return 验证后的配置对象
     * @throws ConfigLoadException 配置加载异常
     */
    @Override
    public RuleConfiguration loadConfig(String configPath) throws ConfigLoadException {
        logger.info("开始加载配置: " + configPath);
        
        try {
            // 加载原始配置
            RuleConfiguration config = doLoad(configPath);
            
            // 验证配置
            if (validator != null) {
                validator.validate(config);
            }
            
            logger.info("配置加载成功: " + configPath);
            return config;
            
        } catch (Exception e) {
            String errorMsg = "配置加载失败: " + configPath + " - " + e.getMessage();
            logger.severe(errorMsg);
            throw new ConfigLoadException(errorMsg, e);
        }
    }
    
    /**
     * 具体的配置加载实现
     * 
     * @param configPath 配置路径
     * @return 配置对象
     * @throws Exception 加载异常
     */
    protected abstract RuleConfiguration doLoad(String configPath) throws Exception;
    
    /**
     * 设置配置验证器
     * 
     * @param validator 配置验证器
     */
    public void setValidator(ConfigValidator validator) {
        this.validator = validator;
    }
    
    /**
     * 获取配置验证器
     * 
     * @return 配置验证器
     */
    public ConfigValidator getValidator() {
        return validator;
    }
}