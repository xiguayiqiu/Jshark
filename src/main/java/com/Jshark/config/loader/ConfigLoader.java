package com.Jshark.config.loader;

import com.Jshark.config.RuleConfiguration;

/**
 * 配置加载器接口
 * 
 * <p>定义配置加载的标准接口，支持从不同来源加载配置。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public interface ConfigLoader {
    
    /**
     * 从指定路径加载配置
     * 
     * @param configPath 配置路径
     * @return 加载的配置对象
     * @throws ConfigLoadException 配置加载异常
     */
    RuleConfiguration loadConfig(String configPath) throws ConfigLoadException;
    
    /**
     * 检查配置路径是否支持
     * 
     * @param configPath 配置路径
     * @return 是否支持该路径格式
     */
    boolean supports(String configPath);
    
    /**
     * 获取加载器名称
     * 
     * @return 加载器名称
     */
    String getName();
    
    /**
     * 获取加载器描述
     * 
     * @return 加载器描述
     */
    String getDescription();
}