package com.Jshark.config;

import com.Jshark.config.manager.ConfigManager;
import com.Jshark.config.loader.ConfigLoadException;
import com.Jshark.config.listener.ConfigListener;
import com.Jshark.config.validation.ValidationResult;

import java.util.logging.Logger;
import java.util.Map;

/**
 * 网络安全威胁配置管理包
 * 
 * <p>提供统一的配置管理接口，支持配置加载、验证、热重载等功能。</p>
 * 
 * <p>使用示例：</p>
 * <pre>
 * {@code
 * // 初始化配置包
 * ConfigPackage.initialize("config/threat-detection.yaml");
 * 
 * // 获取当前配置
 * RuleConfiguration config = ConfigPackage.getCurrentConfig();
 * 
 * // 加载新配置
 * RuleConfiguration newConfig = ConfigPackage.loadConfig("config/new-config.yaml");
 * 
 * // 验证配置
 * ValidationResult result = ConfigPackage.validateConfig(config);
 * 
 * // 开始监控配置变化
 * ConfigPackage.startWatching("config/threat-detection.yaml", 30);
 * }
 * </pre>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public final class ConfigPackage {
    
    private static final Logger logger = Logger.getLogger(ConfigPackage.class.getName());
    
    private static ConfigContext configContext;
    
    // 私有构造函数，防止实例化
    private ConfigPackage() {
        throw new UnsupportedOperationException("工具类不能实例化");
    }
    
    /**
     * 初始化配置包
     * 
     * @param defaultConfigPath 默认配置文件路径
     * @throws ConfigLoadException 配置加载异常
     */
    public static synchronized void initialize(String defaultConfigPath) throws ConfigLoadException {
        if (configContext != null) {
            logger.warning("配置包已经初始化");
            return;
        }
        
        configContext = ConfigContext.getInstance();
        configContext.initialize(defaultConfigPath);
        
        logger.info("网络安全威胁配置包初始化完成");
    }
    
    /**
     * 加载配置
     * 
     * @param configPath 配置路径
     * @return 加载的配置对象
     * @throws ConfigLoadException 配置加载异常
     */
    public static RuleConfiguration loadConfig(String configPath) throws ConfigLoadException {
        checkInitialized();
        return configContext.loadConfig(configPath);
    }
    
    /**
     * 重新加载当前配置
     * 
     * @return 重新加载的配置对象
     * @throws ConfigLoadException 配置加载异常
     */
    public static RuleConfiguration reloadCurrentConfig() throws ConfigLoadException {
        checkInitialized();
        return configContext.reloadCurrentConfig();
    }
    
    /**
     * 验证配置
     * 
     * @param config 配置对象
     * @return 验证结果
     */
    public static ValidationResult validateConfig(RuleConfiguration config) {
        checkInitialized();
        return configContext.validateConfig(config);
    }
    
    /**
     * 开始监控配置文件变化
     * 
     * @param configPath 配置文件路径
     * @param pollInterval 轮询间隔（秒）
     * @throws ConfigLoadException 配置加载异常
     */
    public static void startWatching(String configPath, long pollInterval) throws ConfigLoadException {
        checkInitialized();
        configContext.startConfigWatching(configPath, pollInterval);
    }
    
    /**
     * 开始热重载监控（startWatching的别名）
     * 
     * @param configPath 配置文件路径
     * @param pollInterval 轮询间隔（毫秒）
     * @throws ConfigLoadException 配置加载异常
     */
    public static void startHotReload(String configPath, long pollInterval) throws ConfigLoadException {
        checkInitialized();
        // 将毫秒转换为秒
        long pollIntervalSeconds = pollInterval / 1000;
        configContext.startConfigWatching(configPath, pollIntervalSeconds);
    }
    
    /**
     * 开始使用文件系统监控配置文件变化
     * 
     * @param configPath 配置文件路径
     * @throws ConfigLoadException 配置加载异常
     */
    public static void startWatchingWithFileSystem(String configPath) throws ConfigLoadException {
        checkInitialized();
        configContext.startConfigWatchingWithFileSystem(configPath);
    }
    
    /**
     * 停止监控配置文件变化
     */
    public static void stopWatching() {
        checkInitialized();
        configContext.stopConfigWatching();
    }
    
    /**
     * 停止热重载监控（stopWatching的别名）
     */
    public static void stopHotReload() {
        checkInitialized();
        configContext.stopConfigWatching();
    }
    
    /**
     * 获取当前配置
     * 
     * @return 当前配置对象
     */
    public static RuleConfiguration getCurrentConfig() {
        checkInitialized();
        return configContext.getCurrentConfig();
    }
    
    /**
     * 获取当前配置路径
     * 
     * @return 当前配置路径
     */
    public static String getCurrentConfigPath() {
        checkInitialized();
        return configContext.getCurrentConfigPath();
    }
    
    /**
     * 获取配置管理器
     * 
     * @return 配置管理器
     */
    public static ConfigManager getConfigManager() {
        checkInitialized();
        return configContext.getConfigManager();
    }
    
    /**
     * 获取配置状态信息
     * 
     * @return 配置状态信息
     */
    public static ConfigContext.ConfigStatus getConfigStatus() {
        checkInitialized();
        return configContext.getConfigStatus();
    }
    
    /**
     * 检查是否正在监控配置
     * 
     * @return 是否正在监控
     */
    public static boolean isWatchingConfig() {
        checkInitialized();
        return configContext.isWatchingConfig();
    }
    
    /**
     * 添加配置监听器
     * 
     * @param listener 配置监听器
     */
    public static void addConfigListener(ConfigListener listener) {
        checkInitialized();
        configContext.addConfigListener(listener);
    }
    
    /**
     * 移除配置监听器
     * 
     * @param listener 配置监听器
     */
    public static void removeConfigListener(ConfigListener listener) {
        checkInitialized();
        configContext.removeConfigListener(listener);
    }
    
    /**
     * 获取缓存统计信息
     * 
     * @return 缓存统计信息
     */
    public static Map<String, Object> getCacheStats() {
        checkInitialized();
        return configContext.getConfigManager().getCacheStats();
    }
    
    /**
     * 清除配置缓存
     */
    public static void clearCache() {
        checkInitialized();
        configContext.getConfigManager().clearCache();
    }
    
    /**
     * 销毁配置包
     */
    public static synchronized void destroy() {
        if (configContext != null) {
            configContext.destroy();
            configContext = null;
            logger.info("网络安全威胁配置包已销毁");
        }
    }
    
    /**
     * 检查配置包是否已初始化
     */
    private static void checkInitialized() {
        if (configContext == null) {
            throw new IllegalStateException("配置包未初始化，请先调用initialize()方法");
        }
    }
    
    /**
     * 获取配置包版本信息
     * 
     * @return 版本信息
     */
    public static String getVersion() {
        return "1.0.0";
    }
    
    /**
     * 获取配置包描述信息
     * 
     * @return 描述信息
     */
    public static String getDescription() {
        return "Jshark网络安全威胁配置管理包 - 提供统一的配置加载、验证和热重载功能";
    }
}