package com.Jshark;

import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 数据包处理日志记录器
 * 用于详细追踪数据包处理流程和计数差异问题
 * 修改：不生成log文件，只输出到控制台
 */
public class PacketLogger {
    private static final SimpleDateFormat DATE_FORMAT = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");
    private static AtomicInteger logSequence = new AtomicInteger(0);
    
    static {
        // 初始化日志记录器（不创建文件）
        System.out.println("PacketLogger initialized - Console mode only (no log file will be created)");
    }
    
    /**
     * 记录信息级别日志
     */
    public static void logInfo(String message, String operation) {
        log("INFO", message, operation, null);
    }
    
    /**
     * 记录警告级别日志
     */
    public static void logWarning(String message, String operation) {
        log("WARN", message, operation, null);
    }
    
    /**
     * 记录警告级别日志（别名方法）
     */
    public static void logWarn(String message, String operation) {
        log("WARN", message, operation, null);
    }
    
    /**
     * 记录错误级别日志
     */
    public static void logError(String message, String operation, Throwable error) {
        log("ERROR", message, operation, error);
    }
    
    /**
     * 记录严重错误级别日志
     */
    public static void logCritical(String message, String operation) {
        log("CRITICAL", message, operation, null);
    }
    
    /**
     * 记录调试级别日志
     */
    public static void logDebug(String message, String operation) {
        log("DEBUG", message, operation, null);
    }
    
    /**
     * 记录追踪级别日志
     */
    public static void logTrace(String message, String operation) {
        log("TRACE", message, operation, null);
    }
    
    /**
     * 记录数据包处理详细追踪
     */
    public static void logPacketTrace(int packetNumber, String stage, String details) {
        String message = String.format("Packet #%d - %s: %s", packetNumber, stage, details);
        log("TRACE", message, "PACKET_PROCESSING", null);
    }
    
    /**
     * 记录计数变化
     */
    public static void logCountChange(String counterName, int oldValue, int newValue, String reason) {
        String message = String.format("%s: %d -> %d (%s)", counterName, oldValue, newValue, reason);
        log("DEBUG", message, "COUNT_CHANGE", null);
    }
    
    /**
     * 记录缓存操作
     */
    public static void logCacheOperation(String operation, int cacheSize, int packetNumber) {
        String message = String.format("Cache %s - Size: %d, Packet: #%d", operation, cacheSize, packetNumber);
        log("DEBUG", message, "CACHE_OPERATION", null);
    }
    
    /**
     * 记录数据库操作
     */
    public static void logDatabaseOperation(String operation, int packetNumber, boolean success) {
        String message = String.format("DB %s - Packet: #%d, Success: %s", operation, packetNumber, success);
        log("DEBUG", message, "DATABASE_OPERATION", null);
    }
    
    /**
     * 记录并发操作
     */
    public static void logConcurrentOperation(String operation, String threadName, String details) {
        String message = String.format("Concurrent %s - Thread: %s, Details: %s", operation, threadName, details);
        log("DEBUG", message, "CONCURRENT_OPERATION", null);
    }
    
    /**
     * 内部日志记录方法
     */
    private static void log(String level, String message, String operation, Throwable error) {
        int sequence = logSequence.incrementAndGet();
        String timestamp = DATE_FORMAT.format(new Date());
        String threadName = Thread.currentThread().getName();
        
        String logEntry = String.format("[%s] [%s] [%s] [%s] [%s] %s", 
            sequence, timestamp, level, threadName, operation, message);
        
        // 输出到控制台（所有级别）
        if ("ERROR".equals(level) || "WARN".equals(level)) {
            System.err.println(logEntry);
        } else {
            System.out.println(logEntry);
        }
        
        // 如果有异常，输出堆栈跟踪到控制台
        if (error != null) {
            error.printStackTrace();
        }
    }
    
    /**
     * 关闭日志记录器（空实现，不再需要）
     */
    public static void close() {
        // 不再需要关闭文件，空实现
    }
    
    /**
     * 获取日志文件路径（返回空字符串）
     */
    public static String getLogFilePath() {
        return "";
    }
}