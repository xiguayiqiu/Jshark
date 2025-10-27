package com.Jshark;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

public class ProtocolStatistics {
    
    // 协议统计信息
    private final Map<String, ProtocolStats> protocolStatsMap;
    
    // 会话统计信息（源IP:端口 -> 目标IP:端口）
    private final Map<String, SessionStats> sessionStatsMap;
    
    // 总体统计信息
    private int totalPackets;
    private long totalBytes;
    private long startTime;
    private long endTime;
    
    public ProtocolStatistics() {
        this.protocolStatsMap = new ConcurrentHashMap<>();
        this.sessionStatsMap = new ConcurrentHashMap<>();
        this.totalPackets = 0;
        this.totalBytes = 0;
        this.startTime = Long.MAX_VALUE;
        this.endTime = Long.MIN_VALUE;
    }
    
    /**
     * 添加数据包到统计
     */
    public void addPacket(PacketInfo packetInfo) {
        if (packetInfo == null) {
            PacketLogger.logWarning("Received null packet info", "addPacket");
            return;
        }
        
        // 记录追踪信息
        PacketLogger.logPacketTrace(packetInfo.getNumber(), "STATISTICS_ADDED", packetInfo.getTrackingInfo());
        
        // 更新总体统计
        int oldTotalPackets = totalPackets;
        long oldTotalBytes = totalBytes;
        
        totalPackets++;
        totalBytes += packetInfo.getLength();
        
        PacketLogger.logCountChange("totalPackets", oldTotalPackets, totalPackets, "Protocol statistics updated");
        PacketLogger.logCountChange("totalBytes", (int)oldTotalBytes, (int)totalBytes, "Protocol statistics updated");
        
        // 更新时间范围
        long timestamp = packetInfo.getTimestamp();
        if (timestamp < startTime) {
            PacketLogger.logInfo("Updated start time to: " + timestamp, "TIME_RANGE_UPDATE");
            startTime = timestamp;
        }
        if (timestamp > endTime) {
            PacketLogger.logInfo("Updated end time to: " + timestamp, "TIME_RANGE_UPDATE");
            endTime = timestamp;
        }
        
        // 更新协议统计
        String protocol = packetInfo.getProtocol();
        if (protocol != null && !protocol.equals("-")) {
            ProtocolStats stats = protocolStatsMap.computeIfAbsent(protocol, k -> new ProtocolStats());
            stats.addPacket(packetInfo.getLength());
            
            PacketLogger.logInfo("Added packet to protocol statistics: " + protocol, "PROTOCOL_STATISTICS");
        } else {
            PacketLogger.logWarning("Invalid protocol for packet #" + packetInfo.getNumber() + ": " + protocol, 
                               "PROTOCOL_STATISTICS");
        }
        
        // 更新会话统计
        String source = packetInfo.getSource();
        String destination = packetInfo.getDestination();
        if (source != null && !source.equals("-") && destination != null && !destination.equals("-")) {
            String sessionKey = source + " -> " + destination;
            SessionStats sessionStats = sessionStatsMap.computeIfAbsent(sessionKey, k -> new SessionStats(source, destination));
            sessionStats.addPacket(packetInfo.getLength());
            
            PacketLogger.logInfo("Added packet to session statistics: " + sessionKey, "SESSION_STATISTICS");
        } else {
            PacketLogger.logWarning("Invalid source/destination for packet #" + packetInfo.getNumber() + 
                               ": Source=" + source + ", Destination=" + destination, 
                               "SESSION_STATISTICS");
        }
        
        PacketLogger.logInfo("Successfully added packet #" + packetInfo.getNumber() + " to statistics", 
                           "STATISTICS_UPDATE_COMPLETE");
    }
    
    /**
     * 获取协议统计信息
     */
    public Map<String, ProtocolStats> getProtocolStats() {
        return new HashMap<>(protocolStatsMap);
    }
    
    /**
     * 获取会话统计信息
     */
    public Map<String, SessionStats> getSessionStats() {
        return new HashMap<>(sessionStatsMap);
    }
    
    /**
     * 获取总体统计信息
     */
    public OverallStats getOverallStats() {
        return new OverallStats(totalPackets, totalBytes, startTime, endTime);
    }
    
    /**
     * 清空统计信息
     */
    public void clear() {
        int oldTotalPackets = totalPackets;
        long oldTotalBytes = totalBytes;
        
        protocolStatsMap.clear();
        sessionStatsMap.clear();
        totalPackets = 0;
        totalBytes = 0;
        startTime = Long.MAX_VALUE;
        endTime = Long.MIN_VALUE;
        
        PacketLogger.logCountChange("totalPackets", oldTotalPackets, totalPackets, "Statistics cleared");
        PacketLogger.logCountChange("totalBytes", (int)oldTotalBytes, (int)totalBytes, "Statistics cleared");
        PacketLogger.logInfo("Protocol statistics cleared", "STATISTICS_CLEAR");
    }
    
    /**
     * 协议统计信息类
     */
    public static class ProtocolStats {
        private int packetCount;
        private long totalBytes;
        private long minPacketSize;
        private long maxPacketSize;
        
        public ProtocolStats() {
            this.packetCount = 0;
            this.totalBytes = 0;
            this.minPacketSize = Long.MAX_VALUE;
            this.maxPacketSize = Long.MIN_VALUE;
            
            PacketLogger.logInfo("Created new ProtocolStats instance", "PROTOCOL_STATS_INIT");
        }
        
        public void addPacket(int packetSize) {
            int oldCount = packetCount;
            long oldBytes = totalBytes;
            
            packetCount++;
            totalBytes += packetSize;
            if (packetSize < minPacketSize) minPacketSize = packetSize;
            if (packetSize > maxPacketSize) maxPacketSize = packetSize;
            
            PacketLogger.logCountChange("protocolPacketCount", oldCount, packetCount, "Protocol stats updated");
            PacketLogger.logCountChange("protocolTotalBytes", (int)oldBytes, (int)totalBytes, "Protocol stats updated");
        }
        
        public int getPacketCount() { return packetCount; }
        public long getTotalBytes() { return totalBytes; }
        public long getMinPacketSize() { return minPacketSize == Long.MAX_VALUE ? 0 : minPacketSize; }
        public long getMaxPacketSize() { return maxPacketSize == Long.MIN_VALUE ? 0 : maxPacketSize; }
        public double getAveragePacketSize() { 
            return packetCount > 0 ? (double) totalBytes / packetCount : 0.0; 
        }
    }
    
    /**
     * 会话统计信息类
     */
    public static class SessionStats {
        private final String source;
        private final String destination;
        private int packetCount;
        private long totalBytes;
        
        public SessionStats(String source, String destination) {
            this.source = source;
            this.destination = destination;
            this.packetCount = 0;
            this.totalBytes = 0;
            
            PacketLogger.logInfo("Created new SessionStats for " + source + " -> " + destination, 
                               "SESSION_STATS_INIT");
        }
        
        public void addPacket(int packetSize) {
            int oldCount = packetCount;
            long oldBytes = totalBytes;
            
            packetCount++;
            totalBytes += packetSize;
            
            PacketLogger.logCountChange("sessionPacketCount", oldCount, packetCount, "Session stats updated");
            PacketLogger.logCountChange("sessionTotalBytes", (int)oldBytes, (int)totalBytes, "Session stats updated");
        }
        
        public String getSource() { return source; }
        public String getDestination() { return destination; }
        public int getPacketCount() { return packetCount; }
        public long getTotalBytes() { return totalBytes; }
        public double getAveragePacketSize() { 
            return packetCount > 0 ? (double) totalBytes / packetCount : 0.0; 
        }
    }
    
    /**
     * 总体统计信息类
     */
    public static class OverallStats {
        private final int totalPackets;
        private final long totalBytes;
        private final long startTime;
        private final long endTime;
        
        public OverallStats(int totalPackets, long totalBytes, long startTime, long endTime) {
            this.totalPackets = totalPackets;
            this.totalBytes = totalBytes;
            this.startTime = startTime;
            this.endTime = endTime;
        }
        
        public int getTotalPackets() { return totalPackets; }
        public long getTotalBytes() { return totalBytes; }
        public long getStartTime() { return startTime; }
        public long getEndTime() { return endTime; }
        public long getDuration() { 
            return startTime != Long.MAX_VALUE && endTime != Long.MIN_VALUE ? endTime - startTime : 0; 
        }
        public double getPacketsPerSecond() { 
            long duration = getDuration();
            return duration > 0 ? (double) totalPackets / (duration / 1000.0) : 0.0; 
        }
        public double getBytesPerSecond() { 
            long duration = getDuration();
            return duration > 0 ? (double) totalBytes / (duration / 1000.0) : 0.0; 
        }
    }
}