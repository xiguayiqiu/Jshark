package com.Jshark.detectors;

import com.Jshark.*;
import java.util.*;

/**
 * ICMP Flood攻击检测器
 */
public class ICMPFloodDetector implements DDoSAttackDetector.AttackPatternDetector {
    
    private DDoSConfig config;
    
    public ICMPFloodDetector(DDoSConfig config) {
        this.config = config;
    }
    
    @Override
    public List<DDoSAttackDetector.DDoSAttack> detect(Map<String, List<PacketInfo>> timeWindowPackets) {
        List<DDoSAttackDetector.DDoSAttack> attacks = new ArrayList<>();
        
        if (!config.isEnableICMPFloodDetection()) {
            return attacks;
        }
        
        // 统计每个目标的ICMP Flood特征
        Map<String, ICMPFloodMetrics> targetMetrics = calculateICMPFloodMetrics(timeWindowPackets);
        
        for (Map.Entry<String, ICMPFloodMetrics> entry : targetMetrics.entrySet()) {
            String targetIP = entry.getKey();
            ICMPFloodMetrics metrics = entry.getValue();
            
            if (isICMPFloodAttack(metrics)) {
                String attackType = determineICMPFloodType(metrics);
                
                DDoSAttackDetector.DDoSAttack attack = new DDoSAttackDetector.DDoSAttack(
                    attackType,
                    "多个源IP",
                    targetIP,
                    "中",
                    String.format("检测到针对 %s 的ICMP Flood攻击：%d个源IP发送了%d个ICMP包，平均每个源%.1f个包",
                                targetIP, metrics.sourceCount, metrics.icmpPacketCount, metrics.avgPacketsPerSource)
                );
                
                // 添加详细指标
                attack.addMetric("icmpPacketCount", metrics.icmpPacketCount);
                attack.addMetric("sourceCount", metrics.sourceCount);
                attack.addMetric("avgPacketsPerSource", metrics.avgPacketsPerSource);
                attack.addMetric("echoRequestRatio", metrics.echoRequestRatio);
                attack.addMetric("echoReplyRatio", metrics.echoReplyRatio);
                attack.addMetric("destinationUnreachableRatio", metrics.destinationUnreachableRatio);
                attack.addMetric("timeExceededRatio", metrics.timeExceededRatio);
                
                attacks.add(attack);
            }
        }
        
        return attacks;
    }
    
    /**
     * 计算每个目标的ICMP Flood指标
     */
    private Map<String, ICMPFloodMetrics> calculateICMPFloodMetrics(Map<String, List<PacketInfo>> timeWindowPackets) {
        Map<String, ICMPFloodMetrics> metricsMap = new HashMap<>();
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                if (packet.getProtocol().contains("ICMP")) {
                    String targetIP = packet.getDestination();
                    String info = packet.getInfo();
                    
                    ICMPFloodMetrics metrics = metricsMap.computeIfAbsent(targetIP, k -> new ICMPFloodMetrics());
                    
                    metrics.icmpPacketCount++;
                    metrics.sourceIPs.add(packet.getSource());
                    
                    // 分析ICMP类型
                    if (info != null && !info.isEmpty()) {
                        if (info.contains("Echo (ping) request")) {
                            metrics.echoRequestCount++;
                        } else if (info.contains("Echo (ping) reply")) {
                            metrics.echoReplyCount++;
                        } else if (info.contains("Destination unreachable")) {
                            metrics.destinationUnreachableCount++;
                        } else if (info.contains("Time exceeded")) {
                            metrics.timeExceededCount++;
                        }
                    }
                }
            }
        }
        
        // 计算比率和平均值
        for (ICMPFloodMetrics metrics : metricsMap.values()) {
            metrics.sourceCount = metrics.sourceIPs.size();
            metrics.avgPacketsPerSource = metrics.sourceCount > 0 ? 
                (double) metrics.icmpPacketCount / metrics.sourceCount : 0;
            metrics.echoRequestRatio = metrics.icmpPacketCount > 0 ? 
                (double) metrics.echoRequestCount / metrics.icmpPacketCount : 0;
            metrics.echoReplyRatio = metrics.icmpPacketCount > 0 ? 
                (double) metrics.echoReplyCount / metrics.icmpPacketCount : 0;
            metrics.destinationUnreachableRatio = metrics.icmpPacketCount > 0 ? 
                (double) metrics.destinationUnreachableCount / metrics.icmpPacketCount : 0;
            metrics.timeExceededRatio = metrics.icmpPacketCount > 0 ? 
                (double) metrics.timeExceededCount / metrics.icmpPacketCount : 0;
        }
        
        return metricsMap;
    }
    
    /**
     * 判断是否为ICMP Flood攻击
     */
    private boolean isICMPFloodAttack(ICMPFloodMetrics metrics) {
        return metrics.icmpPacketCount > config.getIcmpFloodThreshold() &&
               metrics.sourceCount > config.getIcmpFloodMinSources() &&
               metrics.avgPacketsPerSource > config.getIcmpFloodMaxPacketsPerSource();
    }
    
    /**
     * 确定ICMP Flood攻击类型
     */
    private String determineICMPFloodType(ICMPFloodMetrics metrics) {
        if (metrics.echoRequestRatio > 0.7) {
            return "ICMP Echo Flood攻击";
        } else if (metrics.echoReplyRatio > 0.7) {
            return "ICMP Reply Flood攻击";
        } else if (metrics.destinationUnreachableRatio > 0.5) {
            return "ICMP Destination Unreachable Flood攻击";
        } else if (metrics.timeExceededRatio > 0.5) {
            return "ICMP Time Exceeded Flood攻击";
        } else {
            return "ICMP Flood攻击";
        }
    }
    
    /**
     * ICMP Flood指标类
     */
    private static class ICMPFloodMetrics {
        int icmpPacketCount = 0;
        int echoRequestCount = 0;
        int echoReplyCount = 0;
        int destinationUnreachableCount = 0;
        int timeExceededCount = 0;
        int sourceCount = 0;
        double avgPacketsPerSource = 0;
        double echoRequestRatio = 0;
        double echoReplyRatio = 0;
        double destinationUnreachableRatio = 0;
        double timeExceededRatio = 0;
        Set<String> sourceIPs = new HashSet<>();
    }
}