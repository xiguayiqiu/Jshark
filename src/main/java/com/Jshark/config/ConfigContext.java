package com.Jshark.config;

import com.Jshark.config.manager.ConfigManager;
import com.Jshark.config.manager.ConfigHotReloadManager;
import com.Jshark.config.loader.ConfigLoadException;
import com.Jshark.config.listener.ConfigListener;
import com.Jshark.config.validation.ValidationResult;

import java.util.logging.Logger;

/**
 * 配置上下文
 * 
 * <p>配置管理包的核心入口点，提供统一的配置管理接口。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigContext {
    
    private static final Logger logger = Logger.getLogger(ConfigContext.class.getName());
    
    private static ConfigContext instance;
    
    private final ConfigManager configManager;
    private final ConfigHotReloadManager hotReloadManager;
    
    private boolean initialized;
    
    /**
     * 私有构造函数
     */
    private ConfigContext() {
        this.configManager = new ConfigManager();
        this.hotReloadManager = new ConfigHotReloadManager(configManager);
        this.initialized = false;
    }
    
    /**
     * 获取配置上下文单例实例
     * 
     * @return 配置上下文实例
     */
    public static synchronized ConfigContext getInstance() {
        if (instance == null) {
            instance = new ConfigContext();
        }
        return instance;
    }
    
    /**
     * 初始化配置上下文
     * 
     * @param defaultConfigPath 默认配置文件路径
     * @throws ConfigLoadException 配置加载异常
     */
    public void initialize(String defaultConfigPath) throws ConfigLoadException {
        if (initialized) {
            logger.warning("配置上下文已经初始化");
            return;
        }
        
        try {
            // 加载默认配置
            if (defaultConfigPath != null && !defaultConfigPath.trim().isEmpty()) {
                configManager.loadConfig(defaultConfigPath);
                logger.info("默认配置加载成功: " + defaultConfigPath);
            }
            
            initialized = true;
            logger.info("配置上下文初始化完成");
            
        } catch (ConfigLoadException e) {
            logger.severe("配置上下文初始化失败: " + e.getMessage());
            throw e;
        }
    }
    
    /**
     * 加载配置
     * 
     * @param configPath 配置路径
     * @return 加载的配置对象
     * @throws ConfigLoadException 配置加载异常
     */
    public RuleConfiguration loadConfig(String configPath) throws ConfigLoadException {
        checkInitialized();
        return configManager.loadConfig(configPath);
    }
    
    /**
     * 重新加载当前配置
     * 
     * @return 重新加载的配置对象
     * @throws ConfigLoadException 配置加载异常
     */
    public RuleConfiguration reloadCurrentConfig() throws ConfigLoadException {
        checkInitialized();
        return configManager.reloadCurrentConfig();
    }
    
    /**
     * 验证配置
     * 
     * @param config 配置对象
     * @return 验证结果
     */
    public ValidationResult validateConfig(RuleConfiguration config) {
        checkInitialized();
        return configManager.validateConfig(config);
    }
    
    /**
     * 开始监控配置文件变化
     * 
     * @param configPath 配置文件路径
     * @param pollInterval 轮询间隔（秒）
     * @throws ConfigLoadException 配置加载异常
     */
    public void startConfigWatching(String configPath, long pollInterval) throws ConfigLoadException {
        checkInitialized();
        hotReloadManager.startWatching(configPath, pollInterval);
    }
    
    /**
     * 开始使用文件系统监控配置文件变化
     * 
     * @param configPath 配置文件路径
     * @throws ConfigLoadException 配置加载异常
     */
    public void startConfigWatchingWithFileSystem(String configPath) throws ConfigLoadException {
        checkInitialized();
        hotReloadManager.startWatchingWithFileSystem(configPath);
    }
    
    /**
     * 停止监控配置文件变化
     */
    public void stopConfigWatching() {
        checkInitialized();
        hotReloadManager.stopWatching();
    }
    
    /**
     * 添加配置监听器
     * 
     * @param listener 配置监听器
     */
    public void addConfigListener(ConfigListener listener) {
        checkInitialized();
        configManager.addConfigListener(listener);
    }
    
    /**
     * 移除配置监听器
     * 
     * @param listener 配置监听器
     */
    public void removeConfigListener(ConfigListener listener) {
        checkInitialized();
        configManager.removeConfigListener(listener);
    }
    
    /**
     * 获取当前配置
     * 
     * @return 当前配置对象
     */
    public RuleConfiguration getCurrentConfig() {
        checkInitialized();
        return configManager.getCurrentConfig();
    }
    
    /**
     * 获取当前配置路径
     * 
     * @return 当前配置路径
     */
    public String getCurrentConfigPath() {
        checkInitialized();
        return configManager.getCurrentConfigPath();
    }
    
    /**
     * 获取配置管理器
     * 
     * @return 配置管理器
     */
    public ConfigManager getConfigManager() {
        return configManager;
    }
    
    /**
     * 获取热重载管理器
     * 
     * @return 热重载管理器
     */
    public ConfigHotReloadManager getHotReloadManager() {
        return hotReloadManager;
    }
    
    /**
     * 检查是否正在监控配置
     * 
     * @return 是否正在监控
     */
    public boolean isWatchingConfig() {
        return hotReloadManager.isWatching();
    }
    
    /**
     * 获取配置状态信息
     * 
     * @return 配置状态信息
     */
    public ConfigStatus getConfigStatus() {
        checkInitialized();
        
        ConfigStatus status = new ConfigStatus();
        status.setInitialized(initialized);
        status.setCurrentConfigPath(configManager.getCurrentConfigPath());
        status.setWatchingConfig(hotReloadManager.isWatching());
        status.setCacheSize(configManager.getCacheSize());
        status.setCacheStats(configManager.getCacheStats());
        
        return status;
    }
    
    /**
     * 销毁配置上下文
     */
    public void destroy() {
        if (!initialized) {
            return;
        }
        
        hotReloadManager.destroy();
        configManager.clearCache();
        
        initialized = false;
        logger.info("配置上下文已销毁");
    }
    
    /**
     * 检查配置上下文是否已初始化
     */
    private void checkInitialized() {
        if (!initialized) {
            throw new IllegalStateException("配置上下文未初始化，请先调用initialize()方法");
        }
    }
    
    /**
     * 配置状态类
     */
    public static class ConfigStatus {
        private boolean initialized;
        private String currentConfigPath;
        private boolean watchingConfig;
        private int cacheSize;
        private Object cacheStats;
        
        // Getter和Setter方法
        public boolean isInitialized() { return initialized; }
        public void setInitialized(boolean initialized) { this.initialized = initialized; }
        
        public String getCurrentConfigPath() { return currentConfigPath; }
        public void setCurrentConfigPath(String currentConfigPath) { this.currentConfigPath = currentConfigPath; }
        
        public boolean isWatchingConfig() { return watchingConfig; }
        public void setWatchingConfig(boolean watchingConfig) { this.watchingConfig = watchingConfig; }
        
        public int getCacheSize() { return cacheSize; }
        public void setCacheSize(int cacheSize) { this.cacheSize = cacheSize; }
        
        public Object getCacheStats() { return cacheStats; }
        public void setCacheStats(Object cacheStats) { this.cacheStats = cacheStats; }
        
        @Override
        public String toString() {
            return "ConfigStatus{" +
                "initialized=" + initialized +
                ", currentConfigPath='" + currentConfigPath + '\'' +
                ", watchingConfig=" + watchingConfig +
                ", cacheSize=" + cacheSize +
                '}';
        }
    }
}