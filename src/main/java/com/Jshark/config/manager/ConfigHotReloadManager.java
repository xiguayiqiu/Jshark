package com.Jshark.config.manager;

import com.Jshark.config.loader.ConfigLoadException;

import java.io.File;
import java.nio.file.*;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

/**
 * 配置热重载管理器
 * 
 * <p>支持配置文件的热重载，当配置文件发生变化时自动重新加载。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigHotReloadManager {
    
    private static final Logger logger = Logger.getLogger(ConfigHotReloadManager.class.getName());
    
    private final ConfigManager configManager;
    private final ScheduledExecutorService scheduler;
    private WatchService watchService;
    private String watchedConfigPath;
    private long lastModified;
    
    private boolean isWatching;
    
    /**
     * 构造函数
     * 
     * @param configManager 配置管理器
     */
    public ConfigHotReloadManager(ConfigManager configManager) {
        this.configManager = configManager;
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "ConfigHotReloadManager");
            t.setDaemon(true);
            return t;
        });
        this.isWatching = false;
    }
    
    /**
     * 开始监控配置文件变化
     * 
     * @param configPath 配置文件路径
     * @param pollInterval 轮询间隔（秒）
     * @throws ConfigLoadException 配置加载异常
     */
    public void startWatching(String configPath, long pollInterval) throws ConfigLoadException {
        if (isWatching) {
            stopWatching();
        }
        
        File configFile = new File(configPath);
        if (!configFile.exists()) {
            throw new ConfigLoadException("配置文件不存在: " + configPath);
        }
        
        this.watchedConfigPath = configPath;
        this.lastModified = configFile.lastModified();
        
        // 启动轮询任务
        scheduler.scheduleAtFixedRate(this::checkForChanges, pollInterval, pollInterval, TimeUnit.SECONDS);
        
        isWatching = true;
        logger.info("开始监控配置文件变化: " + configPath + " (轮询间隔: " + pollInterval + "秒)");
    }
    
    /**
     * 开始使用文件系统监控配置文件变化
     * 
     * @param configPath 配置文件路径
     * @throws ConfigLoadException 配置加载异常
     */
    public void startWatchingWithFileSystem(String configPath) throws ConfigLoadException {
        if (isWatching) {
            stopWatching();
        }
        
        try {
            File configFile = new File(configPath);
            if (!configFile.exists()) {
                throw new ConfigLoadException("配置文件不存在: " + configPath);
            }
            
            this.watchedConfigPath = configPath;
            this.lastModified = configFile.lastModified();
            
            // 创建文件系统监控服务
            this.watchService = FileSystems.getDefault().newWatchService();
            
            Path configDir = configFile.getParentFile().toPath();
            configDir.register(watchService, 
                StandardWatchEventKinds.ENTRY_MODIFY,
                StandardWatchEventKinds.ENTRY_DELETE,
                StandardWatchEventKinds.ENTRY_CREATE);
            
            // 启动监控线程
            Thread watchThread = new Thread(this::watchFileChanges, "ConfigFileWatcher");
            watchThread.setDaemon(true);
            watchThread.start();
            
            isWatching = true;
            logger.info("开始使用文件系统监控配置文件变化: " + configPath);
            
        } catch (Exception e) {
            throw new ConfigLoadException("启动文件系统监控失败: " + e.getMessage(), e);
        }
    }
    
    /**
     * 停止监控配置文件变化
     */
    public void stopWatching() {
        if (!isWatching) {
            return;
        }
        
        scheduler.shutdown();
        
        if (watchService != null) {
            try {
                watchService.close();
            } catch (Exception e) {
                logger.warning("关闭文件系统监控服务失败: " + e.getMessage());
            }
            watchService = null;
        }
        
        isWatching = false;
        watchedConfigPath = null;
        logger.info("停止监控配置文件变化");
    }
    
    /**
     * 检查配置文件是否发生变化
     */
    private void checkForChanges() {
        try {
            File configFile = new File(watchedConfigPath);
            if (!configFile.exists()) {
                logger.warning("监控的配置文件不存在: " + watchedConfigPath);
                stopWatching();
                return;
            }
            
            long currentModified = configFile.lastModified();
            if (currentModified > lastModified) {
                logger.info("检测到配置文件变化，重新加载配置: " + watchedConfigPath);
                
                try {
                    configManager.reloadCurrentConfig();
                    lastModified = currentModified;
                    logger.info("配置文件热重载成功");
                    
                } catch (ConfigLoadException e) {
                    logger.severe("配置文件热重载失败: " + e.getMessage());
                    // 保持旧配置，不更新lastModified时间戳
                }
            }
            
        } catch (Exception e) {
            logger.severe("检查配置文件变化时发生异常: " + e.getMessage());
        }
    }
    
    /**
     * 文件系统监控线程
     */
    private void watchFileChanges() {
        try {
            while (isWatching && watchService != null) {
                WatchKey key = watchService.take();
                
                for (WatchEvent<?> event : key.pollEvents()) {
                    WatchEvent.Kind<?> kind = event.kind();
                    
                    if (kind == StandardWatchEventKinds.OVERFLOW) {
                        continue;
                    }
                    
                    @SuppressWarnings("unchecked")
                    WatchEvent<Path> ev = (WatchEvent<Path>) event;
                    Path filename = ev.context();
                    
                    // 检查是否是监控的配置文件
                    if (filename.toString().equals(new File(watchedConfigPath).getName())) {
                        if (kind == StandardWatchEventKinds.ENTRY_MODIFY) {
                            logger.info("检测到配置文件修改，重新加载配置: " + watchedConfigPath);
                            reloadConfig();
                        } else if (kind == StandardWatchEventKinds.ENTRY_DELETE) {
                            logger.warning("监控的配置文件被删除: " + watchedConfigPath);
                            stopWatching();
                        }
                    }
                }
                
                boolean valid = key.reset();
                if (!valid) {
                    break;
                }
            }
            
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            logger.info("文件系统监控线程被中断");
        } catch (Exception e) {
            logger.severe("文件系统监控线程异常: " + e.getMessage());
        }
    }
    
    /**
     * 重新加载配置
     */
    private void reloadConfig() {
        try {
            File configFile = new File(watchedConfigPath);
            if (!configFile.exists()) {
                logger.warning("配置文件不存在，无法重新加载: " + watchedConfigPath);
                return;
            }
            
            configManager.reloadCurrentConfig();
            lastModified = configFile.lastModified();
            logger.info("配置文件热重载成功");
            
        } catch (ConfigLoadException e) {
            logger.severe("配置文件热重载失败: " + e.getMessage());
        }
    }
    
    /**
     * 检查是否正在监控
     * 
     * @return 是否正在监控
     */
    public boolean isWatching() {
        return isWatching;
    }
    
    /**
     * 获取监控的配置文件路径
     * 
     * @return 配置文件路径
     */
    public String getWatchedConfigPath() {
        return watchedConfigPath;
    }
    
    /**
     * 获取最后修改时间
     * 
     * @return 最后修改时间
     */
    public long getLastModified() {
        return lastModified;
    }
    
    /**
     * 销毁资源
     */
    public void destroy() {
        stopWatching();
        scheduler.shutdownNow();
        
        try {
            if (!scheduler.awaitTermination(5, TimeUnit.SECONDS)) {
                logger.warning("配置热重载管理器关闭超时");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            logger.warning("配置热重载管理器关闭被中断");
        }
        
        logger.info("配置热重载管理器已销毁");
    }
}