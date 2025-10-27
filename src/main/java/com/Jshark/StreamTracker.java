package com.Jshark;

import java.util.*;
import java.util.stream.Collectors;

/**
 * 流跟踪器 - 用于跟踪TCP/UDP流
 */
public class StreamTracker {
    
    /**
     * 流会话类 - 表示一个完整的流会话
     */
    public static class StreamSession {
        private final String sessionKey;
        private final String source;
        private final String destination;
        private final String protocol;
        private final List<PacketInfo> packets;
        private long startTime;
        private long endTime;
        private int totalPackets;
        private long totalBytes;
        
        public StreamSession(String source, String destination, String protocol) {
            this.source = source;
            this.destination = destination;
            this.protocol = protocol;
            this.sessionKey = generateSessionKey(source, destination, protocol);
            this.packets = new ArrayList<>();
            this.startTime = Long.MAX_VALUE;
            this.endTime = Long.MIN_VALUE;
            this.totalPackets = 0;
            this.totalBytes = 0;
        }
        
        public void addPacket(PacketInfo packet) {
            packets.add(packet);
            totalPackets++;
            totalBytes += packet.getLength();
            
            long timestamp = packet.getTimestamp();
            if (timestamp < startTime) startTime = timestamp;
            if (timestamp > endTime) endTime = timestamp;
            
            // 按时间排序
            packets.sort(Comparator.comparingLong(PacketInfo::getTimestamp));
        }
        
        public String getSessionKey() { return sessionKey; }
        public String getSource() { return source; }
        public String getDestination() { return destination; }
        public String getProtocol() { return protocol; }
        public List<PacketInfo> getPackets() { return packets; }
        public long getStartTime() { return startTime; }
        public long getEndTime() { return endTime; }
        public int getTotalPackets() { return totalPackets; }
        public long getTotalBytes() { return totalBytes; }
        public long getDuration() { return endTime - startTime; }
        
        /**
         * 获取流的方向（客户端到服务器或服务器到客户端）
         */
        public String getDirection() {
            if (packets.isEmpty()) return "未知";
            
            // 假设第一个包的源是客户端
            String client = packets.get(0).getSource();
            return source.equals(client) ? "客户端→服务器" : "服务器→客户端";
        }
        
        /**
         * 获取流的ASCII内容（仅显示可打印字符）
         */
        public String getAsciiContent() {
            StringBuilder content = new StringBuilder();
            for (PacketInfo packet : packets) {
                byte[] data = packet.getRawData();
                if (data != null) {
                    for (byte b : data) {
                        if (b >= 32 && b <= 126) { // 可打印ASCII字符
                            content.append((char) b);
                        } else {
                            content.append('.'); // 不可打印字符用点表示
                        }
                    }
                }
            }
            return content.toString();
        }
        
        /**
         * 获取流的十六进制内容
         */
        public String getHexContent() {
            StringBuilder content = new StringBuilder();
            for (PacketInfo packet : packets) {
                byte[] data = packet.getRawData();
                if (data != null) {
                    for (byte b : data) {
                        content.append(String.format("%02X ", b));
                    }
                }
            }
            return content.toString().trim();
        }
    }
    
    private final Map<String, StreamSession> sessions;
    
    public StreamTracker() {
        this.sessions = new HashMap<>();
    }
    
    /**
     * 添加数据包到流跟踪器
     */
    public void addPacket(PacketInfo packet) {
        String protocol = packet.getProtocol();
        String source = packet.getSource();
        String destination = packet.getDestination();
        
        // 调试信息
        PacketLogger.logDebug("流跟踪器收到数据包: 协议=" + protocol + ", 源=" + source + ", 目标=" + destination, "STREAM_TRACKER");
        
        // 只跟踪TCP和UDP流
        if (("TCP".equals(protocol) || "UDP".equals(protocol)) && 
            source != null && destination != null && 
            !source.equals("-") && !destination.equals("-")) {
            
            String sessionKey = generateSessionKey(source, destination, protocol);
            String reverseKey = generateSessionKey(destination, source, protocol);
            
            // 检查是否已存在会话（双向）
            StreamSession session = sessions.get(sessionKey);
            if (session == null) {
                session = sessions.get(reverseKey);
            }
            
            if (session == null) {
                // 创建新会话
                session = new StreamSession(source, destination, protocol);
                sessions.put(sessionKey, session);
                PacketLogger.logInfo("创建新流会话: " + sessionKey, "STREAM_TRACKER");
            }
            
            session.addPacket(packet);
            PacketLogger.logDebug("添加到流会话: " + sessionKey + ", 总包数=" + session.getTotalPackets(), "STREAM_TRACKER");
        } else {
            PacketLogger.logDebug("数据包不符合流跟踪条件", "STREAM_TRACKER");
        }
    }
    
    /**
     * 生成会话键
     */
    private static String generateSessionKey(String source, String destination, String protocol) {
        return protocol + "|" + source + "->" + destination;
    }
    
    /**
     * 获取所有流会话
     */
    public List<StreamSession> getSessions() {
        return sessions.values().stream()
                .sorted(Comparator.comparingLong(StreamSession::getStartTime))
                .collect(Collectors.toList());
    }
    
    /**
     * 根据源和目标地址获取流会话
     */
    public StreamSession getSession(String source, String destination, String protocol) {
        String sessionKey = generateSessionKey(source, destination, protocol);
        String reverseKey = generateSessionKey(destination, source, protocol);
        
        StreamSession session = sessions.get(sessionKey);
        if (session == null) {
            session = sessions.get(reverseKey);
        }
        return session;
    }
    
    /**
     * 清空所有流会话
     */
    public void clear() {
        sessions.clear();
    }
    
    /**
     * 获取流会话统计信息
     */
    public Map<String, Object> getStatistics() {
        Map<String, Object> stats = new HashMap<>();
        stats.put("totalSessions", sessions.size());
        stats.put("tcpSessions", sessions.values().stream().filter(s -> "TCP".equals(s.getProtocol())).count());
        stats.put("udpSessions", sessions.values().stream().filter(s -> "UDP".equals(s.getProtocol())).count());
        stats.put("totalPackets", sessions.values().stream().mapToInt(StreamSession::getTotalPackets).sum());
        stats.put("totalBytes", sessions.values().stream().mapToLong(StreamSession::getTotalBytes).sum());
        return stats;
    }
}