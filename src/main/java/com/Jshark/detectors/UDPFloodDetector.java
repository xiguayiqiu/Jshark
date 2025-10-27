package com.Jshark.detectors;

import com.Jshark.*;
import java.util.*;

/**
 * UDP Flood攻击检测器
 */
public class UDPFloodDetector implements DDoSAttackDetector.AttackPatternDetector {
    
    private DDoSConfig config;
    
    public UDPFloodDetector(DDoSConfig config) {
        this.config = config;
    }
    
    @Override
    public List<DDoSAttackDetector.DDoSAttack> detect(Map<String, List<PacketInfo>> timeWindowPackets) {
        List<DDoSAttackDetector.DDoSAttack> attacks = new ArrayList<>();
        
        if (!config.isEnableUDPFloodDetection()) {
            return attacks;
        }
        
        // 统计每个目标的UDP Flood特征
        Map<String, UDPFloodMetrics> targetMetrics = calculateUDPFloodMetrics(timeWindowPackets);
        
        for (Map.Entry<String, UDPFloodMetrics> entry : targetMetrics.entrySet()) {
            String targetIP = entry.getKey();
            UDPFloodMetrics metrics = entry.getValue();
            
            if (isUDPFloodAttack(metrics)) {
                String attackType = determineUDPFloodType(metrics);
                
                DDoSAttackDetector.DDoSAttack attack = new DDoSAttackDetector.DDoSAttack(
                    attackType,
                    "多个源IP",
                    targetIP,
                    "高",
                    String.format("检测到针对 %s 的UDP Flood攻击：%d个源IP发送了%d个UDP包，平均包大小%.2f字节",
                                targetIP, metrics.sourceCount, metrics.udpCount, metrics.avgPacketSize)
                );
                
                // 添加详细指标
                attack.addMetric("udpCount", metrics.udpCount);
                attack.addMetric("sourceCount", metrics.sourceCount);
                attack.addMetric("portCount", metrics.portCount);
                attack.addMetric("avgPacketSize", metrics.avgPacketSize);
                attack.addMetric("totalBytes", metrics.totalBytes);
                attack.addMetric("portsPerSource", metrics.portsPerSource);
                
                attacks.add(attack);
            }
        }
        
        return attacks;
    }
    
    /**
     * 计算每个目标的UDP Flood指标
     */
    private Map<String, UDPFloodMetrics> calculateUDPFloodMetrics(Map<String, List<PacketInfo>> timeWindowPackets) {
        Map<String, UDPFloodMetrics> metricsMap = new HashMap<>();
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                if (packet.getProtocol().equals("UDP")) {
                    String targetIP = packet.getDestination();
                    UDPFloodMetrics metrics = metricsMap.computeIfAbsent(targetIP, k -> new UDPFloodMetrics());
                    
                    metrics.udpCount++;
                    metrics.sourceIPs.add(packet.getSource());
                    metrics.totalBytes += packet.getLength();
                    
                    // 提取目标端口
                    int port = extractDestinationPort(packet);
                    if (port > 0) {
                        metrics.targetPorts.add(port);
                    }
                }
            }
        }
        
        // 计算比率和平均值
        for (UDPFloodMetrics metrics : metricsMap.values()) {
            metrics.sourceCount = metrics.sourceIPs.size();
            metrics.portCount = metrics.targetPorts.size();
            metrics.avgPacketSize = metrics.udpCount > 0 ? (double) metrics.totalBytes / metrics.udpCount : 0;
            metrics.portsPerSource = metrics.sourceCount > 0 ? (double) metrics.portCount / metrics.sourceCount : 0;
        }
        
        return metricsMap;
    }
    
    /**
     * 判断是否为UDP Flood攻击
     */
    private boolean isUDPFloodAttack(UDPFloodMetrics metrics) {
        return metrics.udpCount > config.getUdpFloodThreshold() &&
               metrics.sourceCount > config.getUdpFloodMinSources() &&
               metrics.avgPacketSize < 100; // UDP Flood通常使用小包
    }
    
    /**
     * 确定UDP Flood攻击类型
     */
    private String determineUDPFloodType(UDPFloodMetrics metrics) {
        if (metrics.portsPerSource > 5 && metrics.portCount > 10) {
            return "UDP随机端口洪水攻击";
        } else if (metrics.portCount < 5) {
            return "UDP定向端口洪水攻击";
        } else {
            return "UDP Flood攻击";
        }
    }
    
    /**
     * 提取目标端口
     */
    private int extractDestinationPort(PacketInfo packet) {
        try {
            String destination = packet.getDestination();
            if (destination != null && destination.contains(":")) {
                String[] parts = destination.split(":");
                if (parts.length >= 2) {
                    return Integer.parseInt(parts[1]);
                }
            }
        } catch (NumberFormatException e) {
            // 忽略端口号解析错误
        }
        return -1;
    }
    
    /**
     * UDP Flood指标类
     */
    private static class UDPFloodMetrics {
        int udpCount = 0;
        int sourceCount = 0;
        int portCount = 0;
        double avgPacketSize = 0;
        long totalBytes = 0;
        double portsPerSource = 0;
        Set<String> sourceIPs = new HashSet<>();
        Set<Integer> targetPorts = new HashSet<>();
    }
}