package com.Jshark.detectors;

import com.Jshark.*;
import java.util.*;

/**
 * HTTP Flood攻击检测器
 */
public class HTTPFloodDetector implements DDoSAttackDetector.AttackPatternDetector {
    
    private DDoSConfig config;
    
    public HTTPFloodDetector(DDoSConfig config) {
        this.config = config;
    }
    
    @Override
    public List<DDoSAttackDetector.DDoSAttack> detect(Map<String, List<PacketInfo>> timeWindowPackets) {
        List<DDoSAttackDetector.DDoSAttack> attacks = new ArrayList<>();
        
        if (!config.isEnableHTTPFloodDetection()) {
            return attacks;
        }
        
        // 统计每个目标的HTTP Flood特征
        Map<String, HTTPFloodMetrics> targetMetrics = calculateHTTPFloodMetrics(timeWindowPackets);
        
        for (Map.Entry<String, HTTPFloodMetrics> entry : targetMetrics.entrySet()) {
            String targetIP = entry.getKey();
            HTTPFloodMetrics metrics = entry.getValue();
            
            if (isHTTPFloodAttack(metrics)) {
                String attackType = determineHTTPFloodType(metrics);
                
                DDoSAttackDetector.DDoSAttack attack = new DDoSAttackDetector.DDoSAttack(
                    attackType,
                    "多个源IP",
                    targetIP,
                    "高",
                    String.format("检测到针对 %s 的HTTP Flood攻击：%d个源IP发送了%d个HTTP请求，平均每个源%.1f个请求",
                                targetIP, metrics.sourceCount, metrics.httpRequestCount, metrics.avgRequestsPerSource)
                );
                
                // 添加详细指标
                attack.addMetric("httpRequestCount", metrics.httpRequestCount);
                attack.addMetric("sourceCount", metrics.sourceCount);
                attack.addMetric("avgRequestsPerSource", metrics.avgRequestsPerSource);
                attack.addMetric("getRequestRatio", metrics.getRequestRatio);
                attack.addMetric("postRequestRatio", metrics.postRequestRatio);
                attack.addMetric("userAgentVariety", metrics.userAgentVariety);
                
                attacks.add(attack);
            }
        }
        
        return attacks;
    }
    
    /**
     * 计算每个目标的HTTP Flood指标
     */
    private Map<String, HTTPFloodMetrics> calculateHTTPFloodMetrics(Map<String, List<PacketInfo>> timeWindowPackets) {
        Map<String, HTTPFloodMetrics> metricsMap = new HashMap<>();
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                if (packet.getProtocol().contains("HTTP")) {
                    String targetIP = packet.getDestination();
                    String info = packet.getInfo();
                    
                    if (info != null && !info.isEmpty()) {
                        HTTPFloodMetrics metrics = metricsMap.computeIfAbsent(targetIP, k -> new HTTPFloodMetrics());
                        
                        metrics.httpRequestCount++;
                        metrics.sourceIPs.add(packet.getSource());
                        
                        // 分析HTTP请求类型
                        if (info.contains("GET ")) {
                            metrics.getRequestCount++;
                        } else if (info.contains("POST ")) {
                            metrics.postRequestCount++;
                        }
                        
                        // 提取User-Agent
                        String userAgent = extractUserAgent(info);
                        if (userAgent != null) {
                            metrics.userAgents.add(userAgent);
                        }
                        
                        // 提取Referer
                        String referer = extractReferer(info);
                        if (referer != null) {
                            metrics.referers.add(referer);
                        }
                    }
                }
            }
        }
        
        // 计算比率和平均值
        for (HTTPFloodMetrics metrics : metricsMap.values()) {
            metrics.sourceCount = metrics.sourceIPs.size();
            metrics.avgRequestsPerSource = metrics.sourceCount > 0 ? 
                (double) metrics.httpRequestCount / metrics.sourceCount : 0;
            metrics.getRequestRatio = metrics.httpRequestCount > 0 ? 
                (double) metrics.getRequestCount / metrics.httpRequestCount : 0;
            metrics.postRequestRatio = metrics.httpRequestCount > 0 ? 
                (double) metrics.postRequestCount / metrics.httpRequestCount : 0;
            metrics.userAgentVariety = metrics.userAgents.size();
            metrics.refererVariety = metrics.referers.size();
        }
        
        return metricsMap;
    }
    
    /**
     * 判断是否为HTTP Flood攻击
     */
    private boolean isHTTPFloodAttack(HTTPFloodMetrics metrics) {
        return metrics.httpRequestCount > config.getHttpFloodThreshold() &&
               metrics.sourceCount > config.getHttpFloodMinSources() &&
               metrics.avgRequestsPerSource > config.getHttpFloodMaxRequestsPerSource() &&
               (metrics.userAgentVariety < metrics.sourceCount * 0.3 || // User-Agent多样性低
                metrics.refererVariety < metrics.sourceCount * 0.3);   // Referer多样性低
    }
    
    /**
     * 确定HTTP Flood攻击类型
     */
    private String determineHTTPFloodType(HTTPFloodMetrics metrics) {
        if (metrics.getRequestRatio > 0.8) {
            return "HTTP GET Flood攻击";
        } else if (metrics.postRequestRatio > 0.8) {
            return "HTTP POST Flood攻击";
        } else if (metrics.userAgentVariety < metrics.sourceCount * 0.2) {
            return "HTTP User-Agent Flood攻击";
        } else {
            return "HTTP Flood攻击";
        }
    }
    
    /**
     * 提取User-Agent
     */
    private String extractUserAgent(String httpInfo) {
        if (httpInfo.contains("User-Agent:")) {
            int start = httpInfo.indexOf("User-Agent:") + 11;
            int end = httpInfo.indexOf("\n", start);
            if (end > start) {
                return httpInfo.substring(start, end).trim();
            }
        }
        return null;
    }
    
    /**
     * 提取Referer
     */
    private String extractReferer(String httpInfo) {
        if (httpInfo.contains("Referer:")) {
            int start = httpInfo.indexOf("Referer:") + 8;
            int end = httpInfo.indexOf("\n", start);
            if (end > start) {
                return httpInfo.substring(start, end).trim();
            }
        }
        return null;
    }
    
    /**
     * HTTP Flood指标类
     */
    private static class HTTPFloodMetrics {
        int httpRequestCount = 0;
        int getRequestCount = 0;
        int postRequestCount = 0;
        int sourceCount = 0;
        double avgRequestsPerSource = 0;
        double getRequestRatio = 0;
        double postRequestRatio = 0;
        int userAgentVariety = 0;
        int refererVariety = 0;
        Set<String> sourceIPs = new HashSet<>();
        Set<String> userAgents = new HashSet<>();
        Set<String> referers = new HashSet<>();
    }
}