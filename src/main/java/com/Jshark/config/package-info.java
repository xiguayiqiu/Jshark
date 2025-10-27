/**
 * Jshark 配置管理包
 * 
 * <p>提供完整的网络安全威胁配置管理功能，支持动态加载、热重载和配置验证。</p>
 * 
 * <h2>主要功能</h2>
 * <ul>
 *   <li>配置加载器接口和实现</li>
 *   <li>配置验证和校验机制</li>
 *   <li>配置热重载和监听</li>
 *   <li>配置管理器和上下文</li>
 * </ul>
 * 
 * <h2>使用示例</h2>
 * <pre>
 * {@code
 * // 创建配置管理器
 * ConfigManager configManager = new ConfigManager();
 * 
 * // 加载配置
 * RuleConfiguration config = configManager.loadConfig("config/threat_detection_rules.yaml");
 * 
 * // 监听配置变化
 * configManager.addConfigListener((oldConfig, newConfig) -> {
 *     System.out.println("配置已更新");
 * });
 * }
 * </pre>
 * 
 * @author Jshark Team
 * @version 1.0
 * @since 2024
 */
package com.Jshark.config;