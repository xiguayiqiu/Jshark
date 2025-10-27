package com.Jshark.detectors;

import com.Jshark.*;
import java.util.*;

/**
 * Slow Loris攻击检测器
 */
public class SlowLorisDetector implements DDoSAttackDetector.AttackPatternDetector {
    
    private DDoSConfig config;
    
    public SlowLorisDetector(DDoSConfig config) {
        this.config = config;
    }
    
    @Override
    public List<DDoSAttackDetector.DDoSAttack> detect(Map<String, List<PacketInfo>> timeWindowPackets) {
        List<DDoSAttackDetector.DDoSAttack> attacks = new ArrayList<>();
        
        if (!config.isEnableSlowLorisDetection()) {
            return attacks;
        }
        
        // 统计Slow Loris攻击特征
        Map<String, SlowLorisMetrics> targetMetrics = calculateSlowLorisMetrics(timeWindowPackets);
        
        for (Map.Entry<String, SlowLorisMetrics> entry : targetMetrics.entrySet()) {
            String targetIP = entry.getKey();
            SlowLorisMetrics metrics = entry.getValue();
            
            if (isSlowLorisAttack(metrics)) {
                String attackType = "Slow Loris攻击";
                
                DDoSAttackDetector.DDoSAttack attack = new DDoSAttackDetector.DDoSAttack(
                    attackType,
                    "多个源IP",
                    targetIP,
                    "中",
                    String.format("检测到针对 %s 的Slow Loris攻击：%d个源IP保持%d个连接，平均连接持续时间%.1f秒",
                                targetIP, metrics.sourceCount, metrics.activeConnections, metrics.avgConnectionDuration)
                );
                
                // 添加详细指标
                attack.addMetric("activeConnections", metrics.activeConnections);
                attack.addMetric("sourceCount", metrics.sourceCount);
                attack.addMetric("avgConnectionDuration", metrics.avgConnectionDuration);
                attack.addMetric("incompleteRequestRatio", metrics.incompleteRequestRatio);
                attack.addMetric("slowRequestRatio", metrics.slowRequestRatio);
                attack.addMetric("keepAliveRatio", metrics.keepAliveRatio);
                
                attacks.add(attack);
            }
        }
        
        return attacks;
    }
    
    /**
     * 计算Slow Loris攻击指标
     */
    private Map<String, SlowLorisMetrics> calculateSlowLorisMetrics(Map<String, List<PacketInfo>> timeWindowPackets) {
        Map<String, SlowLorisMetrics> metricsMap = new HashMap<>();
        
        // 按目标IP和源IP分组统计连接
        Map<String, Map<String, ConnectionMetrics>> connectionMap = new HashMap<>();
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                if (packet.getProtocol().contains("HTTP") || packet.getProtocol().contains("TCP")) {
                    String targetIP = packet.getDestination();
                    String sourceIP = packet.getSource();
                    String info = packet.getInfo();
                    
                    if (info != null && !info.isEmpty()) {
                        Map<String, ConnectionMetrics> targetConnections = connectionMap.computeIfAbsent(targetIP, k -> new HashMap<>());
                        ConnectionMetrics connection = targetConnections.computeIfAbsent(sourceIP, k -> new ConnectionMetrics());
                        connection.lastPacketTime = System.currentTimeMillis();
                        
                        // 分析HTTP连接特征
                        if (info.contains("GET ") || info.contains("POST ")) {
                            connection.httpRequestCount++;
                            
                            // 检查请求是否完整
                            if (!info.contains("\r\n\r\n") || info.length() < 100) {
                                connection.incompleteRequestCount++;
                            }
                            
                            // 检查请求速度
                            if (connection.httpRequestCount > 1) {
                                long timeDiff = connection.lastPacketTime - connection.firstPacketTime;
                                if (timeDiff > config.getSlowLorisMinRequestInterval()) {
                                    connection.slowRequestCount++;
                                }
                            } else {
                                connection.firstPacketTime = connection.lastPacketTime;
                            }
                        }
                        
                        // 检查Keep-Alive头
                        if (info.contains("Connection: keep-alive") || info.contains("Keep-Alive:")) {
                            connection.keepAliveCount++;
                        }
                    }
                }
            }
        }
        
        // 计算每个目标的Slow Loris指标
        for (Map.Entry<String, Map<String, ConnectionMetrics>> targetEntry : connectionMap.entrySet()) {
            String targetIP = targetEntry.getKey();
            Map<String, ConnectionMetrics> connections = targetEntry.getValue();
            
            SlowLorisMetrics metrics = new SlowLorisMetrics();
            
            for (ConnectionMetrics connection : connections.values()) {
                metrics.sourceCount++;
                metrics.activeConnections++;
                
                // 计算连接持续时间
                long duration = (connection.lastPacketTime - connection.firstPacketTime) / 1000;
                metrics.totalConnectionDuration += duration;
                
                // 统计请求特征
                metrics.totalHttpRequests += connection.httpRequestCount;
                metrics.totalIncompleteRequests += connection.incompleteRequestCount;
                metrics.totalSlowRequests += connection.slowRequestCount;
                metrics.totalKeepAlive += connection.keepAliveCount;
            }
            
            // 计算比率和平均值
            if (metrics.sourceCount > 0) {
                metrics.avgConnectionDuration = metrics.totalConnectionDuration / metrics.sourceCount;
                metrics.incompleteRequestRatio = metrics.totalHttpRequests > 0 ? 
                    (double) metrics.totalIncompleteRequests / metrics.totalHttpRequests : 0;
                metrics.slowRequestRatio = metrics.totalHttpRequests > 0 ? 
                    (double) metrics.totalSlowRequests / metrics.totalHttpRequests : 0;
                metrics.keepAliveRatio = metrics.totalHttpRequests > 0 ? 
                    (double) metrics.totalKeepAlive / metrics.totalHttpRequests : 0;
            }
            
            metricsMap.put(targetIP, metrics);
        }
        
        return metricsMap;
    }
    
    /**
     * 判断是否为Slow Loris攻击
     */
    private boolean isSlowLorisAttack(SlowLorisMetrics metrics) {
        return metrics.activeConnections > config.getSlowLorisMinConnections() &&
               metrics.sourceCount > config.getSlowLorisMinSources() &&
               metrics.avgConnectionDuration > config.getSlowLorisMinConnectionDuration() &&
               (metrics.incompleteRequestRatio > 0.3 ||
                metrics.slowRequestRatio > 0.5 ||
                metrics.keepAliveRatio > 0.8);
    }
    
    /**
     * 连接指标类
     */
    private static class ConnectionMetrics {
        int httpRequestCount = 0;
        int incompleteRequestCount = 0;
        int slowRequestCount = 0;
        int keepAliveCount = 0;
        long firstPacketTime = 0;
        long lastPacketTime = 0;
    }
    
    /**
     * Slow Loris指标类
     */
    private static class SlowLorisMetrics {
        int activeConnections = 0;
        int sourceCount = 0;
        double avgConnectionDuration = 0;
        double incompleteRequestRatio = 0;
        double slowRequestRatio = 0;
        double keepAliveRatio = 0;
        int totalHttpRequests = 0;
        int totalIncompleteRequests = 0;
        int totalSlowRequests = 0;
        int totalKeepAlive = 0;
        long totalConnectionDuration = 0;
    }
}