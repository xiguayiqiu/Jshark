package com.Jshark.detectors;

import com.Jshark.*;
import java.util.*;

/**
 * SYN Flood攻击检测器
 */
public class SYNFloodDetector implements DDoSAttackDetector.AttackPatternDetector {
    
    private DDoSConfig config;
    
    public SYNFloodDetector(DDoSConfig config) {
        this.config = config;
    }
    
    @Override
    public List<DDoSAttackDetector.DDoSAttack> detect(Map<String, List<PacketInfo>> timeWindowPackets) {
        List<DDoSAttackDetector.DDoSAttack> attacks = new ArrayList<>();
        
        if (!config.isEnableSYNFloodDetection()) {
            return attacks;
        }
        
        // 统计每个目标的SYN Flood特征
        Map<String, SYNFloodMetrics> targetMetrics = calculateSYNFloodMetrics(timeWindowPackets);
        
        for (Map.Entry<String, SYNFloodMetrics> entry : targetMetrics.entrySet()) {
            String targetIP = entry.getKey();
            SYNFloodMetrics metrics = entry.getValue();
            
            if (isSYNFloodAttack(metrics)) {
                DDoSAttackDetector.DDoSAttack attack = new DDoSAttackDetector.DDoSAttack(
                    "SYN Flood攻击",
                    "多个源IP",
                    targetIP,
                    "高",
                    String.format("检测到针对 %s 的SYN Flood攻击：%d个源IP发送了%d个SYN包，ACK响应率%.2f%%",
                                targetIP, metrics.sourceCount, metrics.synCount, metrics.ackRatio * 100)
                );
                
                // 添加详细指标
                attack.addMetric("synCount", metrics.synCount);
                attack.addMetric("ackCount", metrics.ackCount);
                attack.addMetric("sourceCount", metrics.sourceCount);
                attack.addMetric("ackRatio", metrics.ackRatio);
                attack.addMetric("resetFinRatio", metrics.resetFinRatio);
                
                attacks.add(attack);
            }
        }
        
        return attacks;
    }
    
    /**
     * 计算每个目标的SYN Flood指标
     */
    private Map<String, SYNFloodMetrics> calculateSYNFloodMetrics(Map<String, List<PacketInfo>> timeWindowPackets) {
        Map<String, SYNFloodMetrics> metricsMap = new HashMap<>();
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                if (packet.getProtocol().equals("TCP")) {
                    String targetIP = packet.getDestination();
                    String info = packet.getInfo();
                    
                    if (info != null) {
                        SYNFloodMetrics metrics = metricsMap.computeIfAbsent(targetIP, k -> new SYNFloodMetrics());
                        
                        if (info.contains("SYN") && !info.contains("ACK")) {
                            metrics.synCount++;
                            metrics.sourceIPs.add(packet.getSource());
                        }
                        if (info.contains("ACK")) metrics.ackCount++;
                        if (info.contains("RST")) metrics.resetCount++;
                        if (info.contains("FIN")) metrics.finCount++;
                    }
                }
            }
        }
        
        // 计算比率
        for (SYNFloodMetrics metrics : metricsMap.values()) {
            metrics.sourceCount = metrics.sourceIPs.size();
            metrics.ackRatio = metrics.synCount > 0 ? (double) metrics.ackCount / metrics.synCount : 0;
            metrics.resetFinRatio = metrics.synCount > 0 ? 
                (double) (metrics.resetCount + metrics.finCount) / metrics.synCount : 0;
        }
        
        return metricsMap;
    }
    
    /**
     * 判断是否为SYN Flood攻击
     */
    private boolean isSYNFloodAttack(SYNFloodMetrics metrics) {
        return metrics.synCount > config.getSynFloodThreshold() &&
               metrics.ackRatio < config.getSynAckRatioThreshold() &&
               metrics.sourceCount > config.getSynFloodMinSources() &&
               metrics.resetFinRatio < 0.1; // RST/FIN包比例很低
    }
    
    /**
     * SYN Flood指标类
     */
    private static class SYNFloodMetrics {
        int synCount = 0;
        int ackCount = 0;
        int resetCount = 0;
        int finCount = 0;
        int sourceCount = 0;
        double ackRatio = 0;
        double resetFinRatio = 0;
        Set<String> sourceIPs = new HashSet<>();
    }
}