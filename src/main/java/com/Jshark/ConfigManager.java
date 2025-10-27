package com.Jshark;

import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.Constructor;
import org.yaml.snakeyaml.LoaderOptions;
import com.Jshark.config.RuleConfiguration;

import java.io.*;
import java.nio.file.*;
import java.util.logging.Logger;

/**
 * Configuration Manager - Responsible for loading and saving YAML configuration files
 */
public class ConfigManager {
    private static final Logger logger = Logger.getLogger(ConfigManager.class.getName());
    private static final String DEFAULT_CONFIG_PATH = "config/threat_detection_rules.yaml";
    private final Yaml yaml;
    private final String configPath;
    
    /**
     * Default constructor, using default configuration path
     */
    public ConfigManager() {
        this(DEFAULT_CONFIG_PATH);
    }
    
    /**
     * Constructor with specified configuration file path
     * @param configPath Path to the configuration file
     */
    public ConfigManager(String configPath) {
        this.configPath = configPath;
        // 使用正确的API签名初始化YAML
        // 先创建LoaderOptions对象，然后传递给Constructor
        this.yaml = new Yaml(new Constructor(RuleConfiguration.class, new LoaderOptions()));
        
        // Ensure config directory exists
        ensureConfigDirectoryExists();
    }
    
    /**
     * Load configuration from YAML file
     * @return RuleConfiguration object
     */
    public RuleConfiguration loadConfig() {
        try {
            Path path = Paths.get(configPath);
            
            // Check if file exists, create default config if not
            if (!Files.exists(path)) {
                logger.warning("Configuration file not found: " + configPath + ", will create default configuration");
                RuleConfiguration defaultConfig = RuleConfiguration.getDefaultConfig();
                saveConfig(defaultConfig);
                return defaultConfig;
            }
            
            // Read and parse YAML file
            try (InputStream inputStream = Files.newInputStream(path)) {
                RuleConfiguration config = yaml.load(inputStream);
                if (config == null) {
                    logger.warning("Configuration file parsed as empty, using default configuration");
                    return RuleConfiguration.getDefaultConfig();
                }
                logger.info("Successfully loaded configuration file: " + configPath);
                return config;
            }
        } catch (Exception e) {
            logger.severe("Failed to load configuration file: " + e.getMessage());
            e.printStackTrace();
            // Return default config on error
            return RuleConfiguration.getDefaultConfig();
        }
    }
    
    /**
     * Save configuration to YAML file
     * @param config Configuration object to save
     */
    public void saveConfig(RuleConfiguration config) {
        try {
            Path path = Paths.get(configPath);
            
            // Write to YAML file
            try (Writer writer = Files.newBufferedWriter(path)) {
                yaml.dump(config, writer);
                logger.info("Successfully saved configuration file: " + configPath);
            }
        } catch (Exception e) {
            logger.severe("Failed to save configuration file: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * Ensure configuration directory exists
     */
    private void ensureConfigDirectoryExists() {
        try {
            Path configDir = Paths.get(configPath).getParent();
            if (configDir != null && !Files.exists(configDir)) {
                Files.createDirectories(configDir);
                logger.info("Created configuration directory: " + configDir);
            }
        } catch (Exception e) {
            logger.severe("Failed to create configuration directory: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * Get configuration file path
     * @return Configuration file path
     */
    public String getConfigPath() {
        return configPath;
    }
    
    /**
     * Reload configuration
     * @return Reloaded configuration object
     */
    public RuleConfiguration reloadConfig() {
        return loadConfig();
    }
}