package com.Jshark.config.listener;

import com.Jshark.config.RuleConfiguration;

/**
 * 配置监听器接口
 * 
 * <p>定义配置变化监听的标准接口。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
@FunctionalInterface
public interface ConfigListener {
    
    /**
     * 配置变化回调方法
     * 
     * @param oldConfig 旧配置
     * @param newConfig 新配置
     */
    void onConfigChanged(RuleConfiguration oldConfig, RuleConfiguration newConfig);
}