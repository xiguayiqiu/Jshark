package com.Jshark.detectors;

import com.Jshark.*;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 端口扫描检测器 - 专门检测各种类型的端口扫描攻击
 */
public class PortScanDetector {
    
    private Map<String, PortScanStatistics> scanStatistics;
    private long lastCleanupTime;
    private static final long CLEANUP_INTERVAL = 300000; // 5分钟清理一次
    
    // 配置参数
    private int portScanThreshold = 15;
    private int stealthScanThreshold = 5;
    private int udpScanThreshold = 10;
    private int finScanThreshold = 3;
    private int xmasScanThreshold = 3;
    private int nullScanThreshold = 3;
    
    public PortScanDetector() {
        this.scanStatistics = new ConcurrentHashMap<>();
        this.lastCleanupTime = System.currentTimeMillis();
    }
    
    /**
     * 检测端口扫描攻击
     */
    public List<PortScanAlert> detectPortScans(List<PacketInfo> packets) {
        List<PortScanAlert> alerts = new ArrayList<>();
        
        if (packets == null || packets.isEmpty()) {
            return alerts;
        }
        
        // 清理过期统计信息
        cleanupOldStatistics();
        
        // 分析数据包，更新统计信息
        updateScanStatistics(packets);
        
        // 检测各种类型的端口扫描
        alerts.addAll(detectTCPConnectScans());
        alerts.addAll(detectStealthScans());
        alerts.addAll(detectUDPScans());
        alerts.addAll(detectFINScans());
        alerts.addAll(detectXmasScans());
        alerts.addAll(detectNullScans());
        alerts.addAll(detectSlowScans());
        
        return alerts;
    }
    
    /**
     * 更新端口扫描统计信息
     */
    private void updateScanStatistics(List<PacketInfo> packets) {
        for (PacketInfo packet : packets) {
            String sourceIP = packet.getSource();
            String protocol = packet.getProtocol();
            String info = packet.getInfo();
            
            if (info == null) continue;
            
            PortScanStatistics stats = scanStatistics.computeIfAbsent(sourceIP, 
                k -> new PortScanStatistics(sourceIP));
            
            // 分析TCP连接扫描
            if (protocol.equals("TCP")) {
                if (info.contains("SYN") && !info.contains("ACK")) {
                    stats.tcpSynPackets++;
                    int port = extractDestinationPort(packet);
                    if (port > 0) {
                        stats.targetPorts.add(port);
                        stats.lastScanTime = System.currentTimeMillis();
                    }
                }
                
                // 检测Stealth扫描（半开连接）
                if (info.contains("SYN") && info.contains("ACK")) {
                    stats.tcpSynAckPackets++;
                }
                
                // 检测FIN扫描
                if (info.contains("FIN") && !info.contains("ACK")) {
                    stats.finPackets++;
                    int port = extractDestinationPort(packet);
                    if (port > 0) {
                        stats.finScanPorts.add(port);
                    }
                }
                
                // 检测Xmas扫描
                if (info.contains("FIN") && info.contains("URG") && info.contains("PSH")) {
                    stats.xmasPackets++;
                    int port = extractDestinationPort(packet);
                    if (port > 0) {
                        stats.xmasScanPorts.add(port);
                    }
                }
                
                // 检测Null扫描
                if (!info.contains("SYN") && !info.contains("ACK") && 
                    !info.contains("FIN") && !info.contains("RST") && 
                    !info.contains("URG") && !info.contains("PSH")) {
                    stats.nullPackets++;
                    int port = extractDestinationPort(packet);
                    if (port > 0) {
                        stats.nullScanPorts.add(port);
                    }
                }
            }
            
            // 检测UDP扫描
            if (protocol.equals("UDP")) {
                stats.udpPackets++;
                int port = extractDestinationPort(packet);
                if (port > 0) {
                    stats.udpScanPorts.add(port);
                }
            }
        }
    }
    
    /**
     * 检测TCP连接扫描
     */
    private List<PortScanAlert> detectTCPConnectScans() {
        List<PortScanAlert> alerts = new ArrayList<>();
        
        for (PortScanStatistics stats : scanStatistics.values()) {
            if (stats.targetPorts.size() > portScanThreshold) {
                // 分析端口分布特征
                boolean isLikelyScan = analyzePortDistribution(stats.targetPorts);
                
                if (isLikelyScan) {
                    alerts.add(new PortScanAlert(
                        "TCP连接扫描",
                        stats.sourceIP,
                        "多个目标端口",
                        String.format("检测到来自 %s 的TCP连接扫描：尝试访问 %d 个不同端口", 
                                    stats.sourceIP, stats.targetPorts.size()),
                        "高",
                        System.currentTimeMillis()
                    ));
                }
            }
        }
        
        return alerts;
    }
    
    /**
     * 检测Stealth扫描（半开连接）
     */
    private List<PortScanAlert> detectStealthScans() {
        List<PortScanAlert> alerts = new ArrayList<>();
        
        for (PortScanStatistics stats : scanStatistics.values()) {
            // Stealth扫描特征：大量SYN包，很少SYN-ACK响应
            if (stats.tcpSynPackets > stealthScanThreshold && 
                stats.tcpSynAckPackets < stats.tcpSynPackets * 0.1) {
                alerts.add(new PortScanAlert(
                    "Stealth扫描（半开连接）",
                    stats.sourceIP,
                    "多个目标端口",
                    String.format("检测到来自 %s 的Stealth扫描：%d个SYN包，仅%d个SYN-ACK响应", 
                                stats.sourceIP, stats.tcpSynPackets, stats.tcpSynAckPackets),
                    "中",
                    System.currentTimeMillis()
                ));
            }
        }
        
        return alerts;
    }
    
    /**
     * 检测UDP扫描
     */
    private List<PortScanAlert> detectUDPScans() {
        List<PortScanAlert> alerts = new ArrayList<>();
        
        for (PortScanStatistics stats : scanStatistics.values()) {
            if (stats.udpScanPorts.size() > udpScanThreshold) {
                alerts.add(new PortScanAlert(
                    "UDP端口扫描",
                    stats.sourceIP,
                    "UDP端口",
                    String.format("检测到来自 %s 的UDP扫描：尝试访问 %d 个UDP端口", 
                                stats.sourceIP, stats.udpScanPorts.size()),
                    "中",
                    System.currentTimeMillis()
                ));
            }
        }
        
        return alerts;
    }
    
    /**
     * 检测FIN扫描
     */
    private List<PortScanAlert> detectFINScans() {
        List<PortScanAlert> alerts = new ArrayList<>();
        
        for (PortScanStatistics stats : scanStatistics.values()) {
            if (stats.finScanPorts.size() > finScanThreshold) {
                alerts.add(new PortScanAlert(
                    "FIN扫描",
                    stats.sourceIP,
                    "TCP端口",
                    String.format("检测到来自 %s 的FIN扫描：发送 %d 个FIN包到不同端口", 
                                stats.sourceIP, stats.finScanPorts.size()),
                    "中",
                    System.currentTimeMillis()
                ));
            }
        }
        
        return alerts;
    }
    
    /**
     * 检测Xmas扫描
     */
    private List<PortScanAlert> detectXmasScans() {
        List<PortScanAlert> alerts = new ArrayList<>();
        
        for (PortScanStatistics stats : scanStatistics.values()) {
            if (stats.xmasScanPorts.size() > xmasScanThreshold) {
                alerts.add(new PortScanAlert(
                    "Xmas扫描",
                    stats.sourceIP,
                    "TCP端口",
                    String.format("检测到来自 %s 的Xmas扫描：发送 %d 个Xmas包到不同端口", 
                                stats.sourceIP, stats.xmasScanPorts.size()),
                    "中",
                    System.currentTimeMillis()
                ));
            }
        }
        
        return alerts;
    }
    
    /**
     * 检测Null扫描
     */
    private List<PortScanAlert> detectNullScans() {
        List<PortScanAlert> alerts = new ArrayList<>();
        
        for (PortScanStatistics stats : scanStatistics.values()) {
            if (stats.nullScanPorts.size() > nullScanThreshold) {
                alerts.add(new PortScanAlert(
                    "Null扫描",
                    stats.sourceIP,
                    "TCP端口",
                    String.format("检测到来自 %s 的Null扫描：发送 %d 个Null包到不同端口", 
                                stats.sourceIP, stats.nullScanPorts.size()),
                    "中",
                    System.currentTimeMillis()
                ));
            }
        }
        
        return alerts;
    }
    
    /**
     * 检测慢速扫描（规避检测）
     */
    private List<PortScanAlert> detectSlowScans() {
        List<PortScanAlert> alerts = new ArrayList<>();
        long currentTime = System.currentTimeMillis();
        
        for (PortScanStatistics stats : scanStatistics.values()) {
            // 检测长时间跨度的端口扫描
            if (stats.lastScanTime - stats.firstScanTime > 3600000) { // 1小时
                int totalPorts = stats.targetPorts.size() + stats.udpScanPorts.size() + 
                               stats.finScanPorts.size() + stats.xmasScanPorts.size() + 
                               stats.nullScanPorts.size();
                
                if (totalPorts > 50) { // 总端口数超过50
                    double scanRate = (double) totalPorts / ((currentTime - stats.firstScanTime) / 3600000.0);
                    
                    if (scanRate < 10) { // 每小时扫描速率低于10个端口
                        alerts.add(new PortScanAlert(
                            "慢速扫描",
                            stats.sourceIP,
                            "多个端口",
                            String.format("检测到来自 %s 的慢速扫描：%d小时内扫描了%d个端口（速率：%.2f/小时）", 
                                        stats.sourceIP, 
                                        (currentTime - stats.firstScanTime) / 3600000,
                                        totalPorts, scanRate),
                            "低",
                            System.currentTimeMillis()
                        ));
                    }
                }
            }
        }
        
        return alerts;
    }
    
    /**
     * 分析端口分布特征
     */
    private boolean analyzePortDistribution(Set<Integer> ports) {
        if (ports.size() < 3) return false;
        
        List<Integer> sortedPorts = new ArrayList<>(ports);
        Collections.sort(sortedPorts);
        
        // 计算端口间隔特征
        int gapCount = 0;
        int largeGapCount = 0;
        int consecutiveCount = 0;
        int maxConsecutive = 0;
        
        for (int i = 1; i < sortedPorts.size(); i++) {
            int gap = sortedPorts.get(i) - sortedPorts.get(i-1);
            
            if (gap > 1) {
                gapCount++;
                if (gap > 100) largeGapCount++;
                consecutiveCount = 1;
            } else {
                consecutiveCount++;
                maxConsecutive = Math.max(maxConsecutive, consecutiveCount);
            }
        }
        
        // 扫描特征分析
        boolean hasDiscontinuousPorts = gapCount > ports.size() * 0.6;
        boolean hasLargeGaps = largeGapCount > 3;
        boolean hasWideRange = sortedPorts.size() > 0 && 
                              (sortedPorts.get(sortedPorts.size()-1) - sortedPorts.get(0)) > 10000;
        boolean hasSequentialPattern = maxConsecutive > 5;
        
        // 评分系统
        int score = 0;
        if (hasDiscontinuousPorts) score++;
        if (hasLargeGaps) score++;
        if (hasWideRange) score++;
        if (hasSequentialPattern) score++;
        
        return score >= 2;
    }
    
    /**
     * 提取目标端口
     */
    private int extractDestinationPort(PacketInfo packet) {
        String info = packet.getInfo();
        if (info == null) return -1;
        
        // 从数据包信息中提取端口号
        try {
            // 匹配常见的端口格式
            if (info.contains(">")) {
                String[] parts = info.split(">");
                if (parts.length > 1) {
                    String portPart = parts[1].split("[: ]")[0];
                    return Integer.parseInt(portPart);
                }
            }
            
            // 其他格式的端口提取
            String[] tokens = info.split("\\s+");
            for (String token : tokens) {
                if (token.matches("\\d+")) {
                    int port = Integer.parseInt(token);
                    if (port > 0 && port <= 65535) {
                        return port;
                    }
                }
            }
        } catch (NumberFormatException e) {
            // 端口提取失败
        }
        
        return -1;
    }
    
    /**
     * 清理过期统计信息
     */
    private void cleanupOldStatistics() {
        long currentTime = System.currentTimeMillis();
        if (currentTime - lastCleanupTime < CLEANUP_INTERVAL) {
            return;
        }
        
        scanStatistics.entrySet().removeIf(entry -> 
            currentTime - entry.getValue().lastScanTime > 86400000); // 24小时
        
        lastCleanupTime = currentTime;
    }
    
    /**
     * 端口扫描统计信息类
     */
    private static class PortScanStatistics {
        String sourceIP;
        Set<Integer> targetPorts = new HashSet<>();
        Set<Integer> udpScanPorts = new HashSet<>();
        Set<Integer> finScanPorts = new HashSet<>();
        Set<Integer> xmasScanPorts = new HashSet<>();
        Set<Integer> nullScanPorts = new HashSet<>();
        int tcpSynPackets = 0;
        int tcpSynAckPackets = 0;
        int udpPackets = 0; // 已记录UDP包数量，可用于后续扩展分析
        int finPackets = 0; // 用于后续扩展分析FIN扫描强度
        int xmasPackets = 0; // 用于后续扩展分析Xmas扫描强度
        int nullPackets = 0; // 用于后续扩展分析NULL扫描强度
        long firstScanTime = System.currentTimeMillis();
        long lastScanTime = System.currentTimeMillis();
        
        PortScanStatistics(String sourceIP) {
            this.sourceIP = sourceIP;
        }
    }
    
    /**
     * 端口扫描警报类
     */
    public static class PortScanAlert {
        private String scanType;
        private String sourceIP;
        private String target;
        private String description;
        private String severity;
        private long timestamp;
        private Set<Integer> targetPorts;
        private int portCount;
        private long duration;
        
        public PortScanAlert(String scanType, String sourceIP, String target, 
                           String description, String severity, long timestamp) {
            this.scanType = scanType;
            this.sourceIP = sourceIP;
            this.target = target;
            this.description = description;
            this.severity = severity;
            this.timestamp = timestamp;
            this.targetPorts = new HashSet<>();
            this.portCount = 0;
            this.duration = 0;
        }
        
        // 带端口信息的构造函数
        public PortScanAlert(String scanType, String sourceIP, Set<Integer> targetPorts,
                           String description, String severity, long timestamp, long duration) {
            this.scanType = scanType;
            this.sourceIP = sourceIP;
            this.target = "多个目标端口";
            this.description = description;
            this.severity = severity;
            this.timestamp = timestamp;
            this.targetPorts = targetPorts != null ? targetPorts : new HashSet<>();
            this.portCount = this.targetPorts.size();
            this.duration = duration;
        }
        
        // Getters
        public String getScanType() { return scanType; }
        public String getSourceIP() { return sourceIP; }
        public String getTarget() { return target; }
        public String getDescription() { return description; }
        public String getSeverity() { return severity; }
        public long getTimestamp() { return timestamp; }
        public Set<Integer> getTargetPorts() { return targetPorts; }
        public int getPortCount() { return portCount; }
        public long getDuration() { return duration; }
        
        // Setters
        public void setTargetPorts(Set<Integer> targetPorts) { 
            this.targetPorts = targetPorts; 
            this.portCount = targetPorts.size();
        }
        public void setDuration(long duration) { this.duration = duration; }
    }
}