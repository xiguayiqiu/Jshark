package com.Jshark.detectors;

import com.Jshark.*;
import java.util.*;

/**
 * 反射放大攻击检测器
 */
public class ReflectionAmplificationDetector implements DDoSAttackDetector.AttackPatternDetector {
    
    private DDoSConfig config;
    
    public ReflectionAmplificationDetector(DDoSConfig config) {
        this.config = config;
    }
    
    @Override
    public List<DDoSAttackDetector.DDoSAttack> detect(Map<String, List<PacketInfo>> timeWindowPackets) {
        List<DDoSAttackDetector.DDoSAttack> attacks = new ArrayList<>();
        
        if (!config.isEnableReflectionAmplificationDetection()) {
            return attacks;
        }
        
        // 统计反射放大攻击特征
        Map<String, ReflectionAmplificationMetrics> targetMetrics = calculateReflectionAmplificationMetrics(timeWindowPackets);
        
        for (Map.Entry<String, ReflectionAmplificationMetrics> entry : targetMetrics.entrySet()) {
            String targetIP = entry.getKey();
            ReflectionAmplificationMetrics metrics = entry.getValue();
            
            if (isReflectionAmplificationAttack(metrics)) {
                String attackType = determineReflectionAmplificationType(metrics);
                
                DDoSAttackDetector.DDoSAttack attack = new DDoSAttackDetector.DDoSAttack(
                    attackType,
                    "多个源IP",
                    targetIP,
                    "高",
                    String.format("检测到针对 %s 的反射放大攻击：放大因子%.1f，%d个反射器，%d个受害者",
                                targetIP, metrics.amplificationFactor, metrics.reflectorCount, metrics.victimCount)
                );
                
                // 添加详细指标
                attack.addMetric("amplificationFactor", metrics.amplificationFactor);
                attack.addMetric("reflectorCount", metrics.reflectorCount);
                attack.addMetric("victimCount", metrics.victimCount);
                attack.addMetric("querySize", metrics.avgQuerySize);
                attack.addMetric("responseSize", metrics.avgResponseSize);
                attack.addMetric("dnsRatio", metrics.dnsRatio);
                attack.addMetric("ntpRatio", metrics.ntpRatio);
                attack.addMetric("memcachedRatio", metrics.memcachedRatio);
                
                attacks.add(attack);
            }
        }
        
        return attacks;
    }
    
    /**
     * 计算反射放大攻击指标
     */
    private Map<String, ReflectionAmplificationMetrics> calculateReflectionAmplificationMetrics(Map<String, List<PacketInfo>> timeWindowPackets) {
        Map<String, ReflectionAmplificationMetrics> metricsMap = new HashMap<>();
        
        // 按协议类型分组统计
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                String protocol = packet.getProtocol();
                String targetIP = packet.getDestination();
                
                if (isAmplificationProtocol(protocol)) {
                    ReflectionAmplificationMetrics metrics = metricsMap.computeIfAbsent(targetIP, k -> new ReflectionAmplificationMetrics());
                    
                    // 统计协议类型
                    if (protocol.contains("DNS")) {
                        metrics.dnsPacketCount++;
                        metrics.totalQuerySize += estimateDNSPacketSize(packet.getInfo());
                        metrics.totalResponseSize += estimateDNSResponseSize(packet.getInfo());
                    } else if (protocol.contains("NTP")) {
                        metrics.ntpPacketCount++;
                        metrics.totalQuerySize += estimateNTPPacketSize(packet.getInfo());
                        metrics.totalResponseSize += estimateNTPResponseSize(packet.getInfo());
                    } else if (protocol.contains("Memcached")) {
                        metrics.memcachedPacketCount++;
                        metrics.totalQuerySize += estimateMemcachedPacketSize(packet.getInfo());
                        metrics.totalResponseSize += estimateMemcachedResponseSize(packet.getInfo());
                    }
                    
                    // 统计反射器和受害者
                    metrics.reflectors.add(packet.getSource());
                    metrics.victims.add(targetIP);
                }
            }
        }
        
        // 计算比率和平均值
        for (ReflectionAmplificationMetrics metrics : metricsMap.values()) {
            metrics.reflectorCount = metrics.reflectors.size();
            metrics.victimCount = metrics.victims.size();
            
            int totalPackets = metrics.dnsPacketCount + metrics.ntpPacketCount + metrics.memcachedPacketCount;
            
            if (totalPackets > 0) {
                metrics.dnsRatio = (double) metrics.dnsPacketCount / totalPackets;
                metrics.ntpRatio = (double) metrics.ntpPacketCount / totalPackets;
                metrics.memcachedRatio = (double) metrics.memcachedPacketCount / totalPackets;
                
                metrics.avgQuerySize = metrics.totalQuerySize / totalPackets;
                metrics.avgResponseSize = metrics.totalResponseSize / totalPackets;
                
                if (metrics.avgQuerySize > 0) {
                    metrics.amplificationFactor = metrics.avgResponseSize / metrics.avgQuerySize;
                }
            }
        }
        
        return metricsMap;
    }
    
    /**
     * 判断是否为反射放大攻击
     */
    private boolean isReflectionAmplificationAttack(ReflectionAmplificationMetrics metrics) {
        return metrics.amplificationFactor > config.getReflectionAmplificationMinFactor() &&
               metrics.reflectorCount > config.getReflectionAmplificationMinReflectors() &&
               metrics.victimCount > config.getReflectionAmplificationMinVictims() &&
               (metrics.dnsRatio > 0.3 || metrics.ntpRatio > 0.3 || metrics.memcachedRatio > 0.3);
    }
    
    /**
     * 确定反射放大攻击类型
     */
    private String determineReflectionAmplificationType(ReflectionAmplificationMetrics metrics) {
        if (metrics.dnsRatio > 0.5) {
            return "DNS反射放大攻击";
        } else if (metrics.ntpRatio > 0.5) {
            return "NTP反射放大攻击";
        } else if (metrics.memcachedRatio > 0.5) {
            return "Memcached反射放大攻击";
        } else {
            return "反射放大攻击";
        }
    }
    
    /**
     * 判断是否为放大协议
     */
    private boolean isAmplificationProtocol(String protocol) {
        return protocol.contains("DNS") || protocol.contains("NTP") || protocol.contains("Memcached");
    }
    
    /**
     * 估算DNS查询包大小
     */
    private int estimateDNSPacketSize(String info) {
        if (info == null || info.isEmpty()) return 64;
        // 简单估算：查询包通常较小
        return Math.min(info.length() / 2, 128);
    }
    
    /**
     * 估算DNS响应包大小
     */
    private int estimateDNSResponseSize(String info) {
        if (info == null || info.isEmpty()) return 512;
        // DNS响应通常比查询大很多
        return Math.min(info.length() * 2, 4096);
    }
    
    /**
     * 估算NTP查询包大小
     */
    private int estimateNTPPacketSize(String info) {
        if (info == null || info.isEmpty()) return 48;
        return Math.min(info.length() / 2, 96);
    }
    
    /**
     * 估算NTP响应包大小
     */
    private int estimateNTPResponseSize(String info) {
        if (info == null || info.isEmpty()) return 468;
        return Math.min(info.length() * 3, 1400);
    }
    
    /**
     * 估算Memcached查询包大小
     */
    private int estimateMemcachedPacketSize(String info) {
        if (info == null || info.isEmpty()) return 15;
        return Math.min(info.length() / 2, 30);
    }
    
    /**
     * 估算Memcached响应包大小
     */
    private int estimateMemcachedResponseSize(String info) {
        if (info == null || info.isEmpty()) return 75000;
        // Memcached响应可能非常大
        return Math.min(info.length() * 100, 100000);
    }
    
    /**
     * 反射放大攻击指标类
     */
    private static class ReflectionAmplificationMetrics {
        int dnsPacketCount = 0;
        int ntpPacketCount = 0;
        int memcachedPacketCount = 0;
        int reflectorCount = 0;
        int victimCount = 0;
        double amplificationFactor = 0;
        double dnsRatio = 0;
        double ntpRatio = 0;
        double memcachedRatio = 0;
        double avgQuerySize = 0;
        double avgResponseSize = 0;
        double totalQuerySize = 0;
        double totalResponseSize = 0;
        Set<String> reflectors = new HashSet<>();
        Set<String> victims = new HashSet<>();
    }
}