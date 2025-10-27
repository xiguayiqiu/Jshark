package com.Jshark.config.manager;

import com.Jshark.config.RuleConfiguration;
import com.Jshark.config.loader.ConfigLoader;
import com.Jshark.config.loader.ConfigLoadException;
import com.Jshark.config.loader.YamlConfigLoader;
import com.Jshark.config.listener.ConfigListener;
import com.Jshark.config.validation.ConfigValidator;
import com.Jshark.config.validation.ValidationResult;

import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Logger;

/**
 * 配置管理器
 * 
 * <p>负责管理网络安全威胁检测配置的加载、缓存、验证和监听。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigManager {
    
    private static final Logger logger = Logger.getLogger(ConfigManager.class.getName());
    
    private final Map<String, RuleConfiguration> configCache;
    private final List<ConfigLoader> configLoaders;
    private final List<ConfigListener> configListeners;
    private final ConfigValidator validator;
    
    private RuleConfiguration currentConfig;
    private String currentConfigPath;
    
    /**
     * 默认构造函数
     */
    public ConfigManager() {
        this.configCache = new HashMap<>();
        this.configLoaders = new ArrayList<>();
        this.configListeners = new CopyOnWriteArrayList<>();
        this.validator = new ConfigValidator();
        
        // 注册默认的配置加载器
        registerDefaultLoaders();
    }
    
    /**
     * 构造函数，指定验证器
     * 
     * @param validator 配置验证器
     */
    public ConfigManager(ConfigValidator validator) {
        this.configCache = new HashMap<>();
        this.configLoaders = new ArrayList<>();
        this.configListeners = new CopyOnWriteArrayList<>();
        this.validator = validator;
        
        // 注册默认的配置加载器
        registerDefaultLoaders();
    }
    
    /**
     * 加载配置
     * 
     * @param configPath 配置路径
     * @return 加载的配置对象
     * @throws ConfigLoadException 配置加载异常
     */
    public RuleConfiguration loadConfig(String configPath) throws ConfigLoadException {
        logger.info("开始加载配置: " + configPath);
        
        // 检查缓存
        if (configCache.containsKey(configPath)) {
            logger.info("从缓存加载配置: " + configPath);
            RuleConfiguration cachedConfig = configCache.get(configPath);
            setCurrentConfig(cachedConfig, configPath);
            return cachedConfig;
        }
        
        // 查找合适的配置加载器
        ConfigLoader loader = findSuitableLoader(configPath);
        if (loader == null) {
            throw new ConfigLoadException("找不到支持该路径的配置加载器: " + configPath,
                configPath, ConfigLoadException.ErrorType.UNSUPPORTED_FORMAT);
        }
        
        // 加载配置
        RuleConfiguration config = loader.loadConfig(configPath);
        
        // 缓存配置
        configCache.put(configPath, config);
        
        // 设置为当前配置
        setCurrentConfig(config, configPath);
        
        logger.info("配置加载完成: " + configPath);
        return config;
    }
    
    /**
     * 重新加载当前配置
     * 
     * @return 重新加载的配置对象
     * @throws ConfigLoadException 配置加载异常
     */
    public RuleConfiguration reloadCurrentConfig() throws ConfigLoadException {
        if (currentConfigPath == null) {
            throw new ConfigLoadException("没有当前配置路径，无法重新加载");
        }
        
        // 清除缓存
        configCache.remove(currentConfigPath);
        
        // 重新加载
        return loadConfig(currentConfigPath);
    }
    
    /**
     * 验证配置
     * 
     * @param config 配置对象
     * @return 验证结果
     */
    public ValidationResult validateConfig(RuleConfiguration config) {
        return validator.validateWithResult(config);
    }
    
    /**
     * 获取当前配置
     * 
     * @return 当前配置对象
     */
    public RuleConfiguration getCurrentConfig() {
        return currentConfig;
    }
    
    /**
     * 获取当前配置路径
     * 
     * @return 当前配置路径
     */
    public String getCurrentConfigPath() {
        return currentConfigPath;
    }
    
    /**
     * 注册配置加载器
     * 
     * @param loader 配置加载器
     */
    public void registerConfigLoader(ConfigLoader loader) {
        configLoaders.add(loader);
        logger.info("注册配置加载器: " + loader.getName());
    }
    
    /**
     * 注销配置加载器
     * 
     * @param loader 配置加载器
     */
    public void unregisterConfigLoader(ConfigLoader loader) {
        configLoaders.remove(loader);
        logger.info("注销配置加载器: " + loader.getName());
    }
    
    /**
     * 添加配置监听器
     * 
     * @param listener 配置监听器
     */
    public void addConfigListener(ConfigListener listener) {
        configListeners.add(listener);
        logger.info("添加配置监听器: " + listener.getClass().getSimpleName());
    }
    
    /**
     * 移除配置监听器
     * 
     * @param listener 配置监听器
     */
    public void removeConfigListener(ConfigListener listener) {
        configListeners.remove(listener);
        logger.info("移除配置监听器: " + listener.getClass().getSimpleName());
    }
    
    /**
     * 获取所有注册的配置加载器
     * 
     * @return 配置加载器列表
     */
    public List<ConfigLoader> getConfigLoaders() {
        return new ArrayList<>(configLoaders);
    }
    
    /**
     * 获取所有配置监听器
     * 
     * @return 配置监听器列表
     */
    public List<ConfigListener> getConfigListeners() {
        return new ArrayList<>(configListeners);
    }
    
    /**
     * 清除配置缓存
     */
    public void clearCache() {
        configCache.clear();
        logger.info("配置缓存已清除");
    }
    
    /**
     * 获取缓存大小
     * 
     * @return 缓存大小
     */
    public int getCacheSize() {
        return configCache.size();
    }
    
    /**
     * 获取缓存统计信息
     * 
     * @return 缓存统计信息
     */
    public Map<String, Object> getCacheStats() {
        Map<String, Object> stats = new HashMap<>();
        stats.put("cacheSize", configCache.size());
        stats.put("cachedPaths", new ArrayList<>(configCache.keySet()));
        stats.put("currentConfigPath", currentConfigPath);
        stats.put("registeredLoaders", configLoaders.size());
        stats.put("activeListeners", configListeners.size());
        
        return stats;
    }
    
    /**
     * 注册默认的配置加载器
     */
    private void registerDefaultLoaders() {
        registerConfigLoader(new YamlConfigLoader(validator));
    }
    
    /**
     * 查找合适的配置加载器
     * 
     * @param configPath 配置路径
     * @return 合适的配置加载器
     */
    private ConfigLoader findSuitableLoader(String configPath) {
        for (ConfigLoader loader : configLoaders) {
            if (loader.supports(configPath)) {
                return loader;
            }
        }
        return null;
    }
    
    /**
     * 设置当前配置并通知监听器
     * 
     * @param config 新配置
     * @param configPath 配置路径
     */
    private void setCurrentConfig(RuleConfiguration config, String configPath) {
        RuleConfiguration oldConfig = this.currentConfig;
        this.currentConfig = config;
        this.currentConfigPath = configPath;
        
        // 通知监听器
        notifyConfigChanged(oldConfig, config);
    }
    
    /**
     * 通知配置变化
     * 
     * @param oldConfig 旧配置
     * @param newConfig 新配置
     */
    private void notifyConfigChanged(RuleConfiguration oldConfig, RuleConfiguration newConfig) {
        for (ConfigListener listener : configListeners) {
            try {
                listener.onConfigChanged(oldConfig, newConfig);
            } catch (Exception e) {
                logger.warning("配置监听器执行失败: " + e.getMessage());
            }
        }
    }
}