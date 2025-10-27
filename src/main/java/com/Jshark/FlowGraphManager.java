package com.Jshark;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 流量图管理器 - 负责收集和统计流量数据，为流量图提供数据支持
 */
public class FlowGraphManager {
    
    // 时间窗口统计（按分钟、小时等时间粒度）
    private final Map<Long, TimeWindowStats> timeWindowStats;
    
    // 协议分布统计
    private final Map<String, ProtocolStats> protocolStats;
    
    // 会话流量统计
    private final Map<String, SessionFlowStats> sessionStats;
    
    // 实时流量速率统计
    private final AtomicLong lastUpdateTime;
    private final AtomicLong packetCount;
    private final AtomicLong byteCount;
    
    // 配置参数
    private final int timeWindowSize; // 时间窗口大小（秒）
    private final int maxTimeWindows; // 最大时间窗口数量
    
    public FlowGraphManager() {
        this.timeWindowStats = new ConcurrentHashMap<>();
        this.protocolStats = new ConcurrentHashMap<>();
        this.sessionStats = new ConcurrentHashMap<>();
        this.lastUpdateTime = new AtomicLong(System.currentTimeMillis());
        this.packetCount = new AtomicLong(0);
        this.byteCount = new AtomicLong(0);
        this.timeWindowSize = 60; // 默认60秒一个时间窗口
        this.maxTimeWindows = 60; // 保留60个时间窗口（1小时数据）
    }
    
    /**
     * 添加数据包到流量统计
     */
    public void addPacket(PacketInfo packetInfo) {
        if (packetInfo == null) return;
        
        long currentTime = System.currentTimeMillis();
        long windowKey = getTimeWindowKey(currentTime);
        
        // 更新实时统计
        packetCount.incrementAndGet();
        byteCount.addAndGet(packetInfo.getLength());
        
        // 更新时间窗口统计
        TimeWindowStats windowStats = timeWindowStats.computeIfAbsent(windowKey, 
            k -> new TimeWindowStats(windowKey));
        windowStats.addPacket(packetInfo);
        
        // 更新协议统计
        String protocol = packetInfo.getProtocol();
        if (protocol != null && !protocol.equals("-")) {
            ProtocolStats protocolStat = protocolStats.computeIfAbsent(protocol, 
                k -> new ProtocolStats(protocol));
            protocolStat.addPacket(packetInfo);
        }
        
        // 更新会话统计
        String source = packetInfo.getSource();
        String destination = packetInfo.getDestination();
        if (source != null && !source.equals("-") && destination != null && !destination.equals("-")) {
            String sessionKey = source + " -> " + destination;
            SessionFlowStats sessionStat = sessionStats.computeIfAbsent(sessionKey,
                k -> new SessionFlowStats(source, destination));
            sessionStat.addPacket(packetInfo);
        }
        
        // 清理过期的时间窗口
        cleanupOldTimeWindows(currentTime);
        
        lastUpdateTime.set(currentTime);
    }
    
    /**
     * 获取时间窗口的键值
     */
    private long getTimeWindowKey(long timestamp) {
        return (timestamp / (timeWindowSize * 1000L)) * timeWindowSize;
    }
    
    /**
     * 清理过期的时间窗口数据
     */
    private void cleanupOldTimeWindows(long currentTime) {
        long currentWindowKey = getTimeWindowKey(currentTime);
        long oldestAllowedKey = currentWindowKey - (maxTimeWindows * timeWindowSize);
        
        timeWindowStats.keySet().removeIf(key -> key < oldestAllowedKey);
    }
    
    /**
     * 获取流量趋势数据（用于折线图）
     */
    public List<TimeWindowStats> getTrafficTrendData() {
        List<TimeWindowStats> result = new ArrayList<>(timeWindowStats.values());
        result.sort(Comparator.comparingLong(TimeWindowStats::getWindowKey));
        return result;
    }
    
    /**
     * 获取协议分布数据（用于饼图）
     */
    public List<ProtocolStats> getProtocolDistributionData() {
        return new ArrayList<>(protocolStats.values());
    }
    
    /**
     * 获取会话流量数据（用于会话统计）
     */
    public List<SessionFlowStats> getSessionFlowData() {
        List<SessionFlowStats> result = new ArrayList<>(sessionStats.values());
        result.sort((s1, s2) -> Long.compare(s2.getTotalBytes(), s1.getTotalBytes()));
        return result.subList(0, Math.min(result.size(), 20)); // 返回前20个会话
    }
    
    /**
     * 获取实时流量速率
     */
    public TrafficRate getCurrentTrafficRate() {
        long currentTime = System.currentTimeMillis();
        long elapsed = currentTime - lastUpdateTime.get();
        
        if (elapsed == 0) elapsed = 1; // 避免除零
        
        double packetsPerSecond = (double) packetCount.get() / (elapsed / 1000.0);
        double bytesPerSecond = (double) byteCount.get() / (elapsed / 1000.0);
        
        return new TrafficRate(packetsPerSecond, bytesPerSecond);
    }
    
    /**
     * 重置实时统计
     */
    public void resetRealTimeStats() {
        packetCount.set(0);
        byteCount.set(0);
        lastUpdateTime.set(System.currentTimeMillis());
    }
    
    /**
     * 时间窗口统计类
     */
    public static class TimeWindowStats {
        private final long windowKey;
        private int packetCount;
        private long totalBytes;
        private final Map<String, Integer> protocolCounts;
        
        public TimeWindowStats(long windowKey) {
            this.windowKey = windowKey;
            this.packetCount = 0;
            this.totalBytes = 0;
            this.protocolCounts = new ConcurrentHashMap<>();
        }
        
        public void addPacket(PacketInfo packetInfo) {
            packetCount++;
            totalBytes += packetInfo.getLength();
            
            String protocol = packetInfo.getProtocol();
            if (protocol != null && !protocol.equals("-")) {
                protocolCounts.merge(protocol, 1, Integer::sum);
            }
        }
        
        // Getters
        public long getWindowKey() { return windowKey; }
        public int getPacketCount() { return packetCount; }
        public long getTotalBytes() { return totalBytes; }
        public Map<String, Integer> getProtocolCounts() { return protocolCounts; }
        public String getFormattedTime() {
            return String.format("%tH:%tM", new Date(windowKey * 1000), new Date(windowKey * 1000));
        }
    }
    
    /**
     * 协议统计类
     */
    public static class ProtocolStats {
        private final String protocol;
        private int packetCount;
        private long totalBytes;
        
        public ProtocolStats(String protocol) {
            this.protocol = protocol;
            this.packetCount = 0;
            this.totalBytes = 0;
        }
        
        public void addPacket(PacketInfo packetInfo) {
            packetCount++;
            totalBytes += packetInfo.getLength();
        }
        
        // Getters
        public String getProtocol() { return protocol; }
        public int getPacketCount() { return packetCount; }
        public long getTotalBytes() { return totalBytes; }
    }
    
    /**
     * 会话流量统计类
     */
    public static class SessionFlowStats {
        private final String source;
        private final String destination;
        private int packetCount;
        private long totalBytes;
        private long startTime;
        private long endTime;
        
        public SessionFlowStats(String source, String destination) {
            this.source = source;
            this.destination = destination;
            this.packetCount = 0;
            this.totalBytes = 0;
            this.startTime = Long.MAX_VALUE;
            this.endTime = Long.MIN_VALUE;
        }
        
        public void addPacket(PacketInfo packetInfo) {
            packetCount++;
            totalBytes += packetInfo.getLength();
            
            long timestamp = packetInfo.getTimestamp();
            if (timestamp < startTime) startTime = timestamp;
            if (timestamp > endTime) endTime = timestamp;
        }
        
        // Getters
        public String getSource() { return source; }
        public String getDestination() { return destination; }
        public int getPacketCount() { return packetCount; }
        public long getTotalBytes() { return totalBytes; }
        public long getDuration() { return endTime - startTime; }
        public double getPacketsPerSecond() {
            return getDuration() > 0 ? (double) packetCount / (getDuration() / 1000.0) : 0.0;
        }
    }
    
    /**
     * 流量速率类
     */
    public static class TrafficRate {
        private final double packetsPerSecond;
        private final double bytesPerSecond;
        
        public TrafficRate(double packetsPerSecond, double bytesPerSecond) {
            this.packetsPerSecond = packetsPerSecond;
            this.bytesPerSecond = bytesPerSecond;
        }
        
        // Getters
        public double getPacketsPerSecond() { return packetsPerSecond; }
        public double getBytesPerSecond() { return bytesPerSecond; }
    }
}