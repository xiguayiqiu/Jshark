package com.Jshark;

import java.sql.SQLException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * 错误处理器 - 统一管理异常处理，确保计数一致性
 */
public class ErrorHandler {
    
    private static final ErrorHandler instance = new ErrorHandler();
    
    private ErrorHandler() {
        // 私有构造函数
    }
    
    public static ErrorHandler getInstance() {
        return instance;
    }
    
    /**
     * 处理数据库操作异常，确保计数一致性
     */
    public void handleDatabaseError(SQLException e, String operation, PacketInfo packetInfo, 
                                   AtomicInteger counter, String counterName) {
        // 记录错误
        PacketLogger.logError("Database error in " + operation + ": " + e.getMessage(), 
                            "DATABASE_ERROR", e);
        
        // 如果数据包信息不为空，记录追踪信息
        if (packetInfo != null) {
            PacketLogger.logPacketTrace(packetInfo.getNumber(), "DATABASE_ERROR", 
                                      packetInfo.getTrackingInfo());
        }
        
        // 调整计数器（如果提供）
        if (counter != null) {
            int oldCount = counter.get();
            counter.decrementAndGet();
            int newCount = counter.get();
            PacketLogger.logCountChange(counterName, oldCount, newCount, 
                                      "Database error: " + e.getMessage());
        }
        
        // 记录详细的SQL状态信息
        logSQLStateInfo(e);
    }
    
    /**
     * 处理一般异常，确保系统稳定性
     */
    public void handleGeneralError(Exception e, String operation, String context) {
        // 记录错误
        PacketLogger.logError("Error in " + operation + " (" + context + "): " + e.getMessage(), 
                            "GENERAL_ERROR", e);
        
        // 根据异常类型采取不同措施
        if (e instanceof InterruptedException) {
            // 恢复中断状态
            Thread.currentThread().interrupt();
            PacketLogger.logWarning("Thread interrupted during " + operation, "THREAD_INTERRUPTED");
        }
    }
    
    /**
     * 处理一般错误（包括Error类型）
     */
    public void handleGeneralError(Throwable e, String operation, String context) {
        // 记录错误
        PacketLogger.logError("Error in " + operation + " (" + context + "): " + e.getMessage(), 
                            "GENERAL_ERROR", e);
        
        // 根据异常类型采取不同措施
        if (e instanceof InterruptedException) {
            // 恢复中断状态
            Thread.currentThread().interrupt();
            PacketLogger.logWarning("Thread interrupted during " + operation, "THREAD_INTERRUPTED");
        } else if (e instanceof OutOfMemoryError) {
            // 内存不足错误，需要紧急处理
            handleOutOfMemoryError((OutOfMemoryError) e, operation);
        }
    }
    
    /**
     * 处理网络相关异常
     */
    public void handleNetworkError(Exception e, String operation, String networkContext) {
        PacketLogger.logError("Network error in " + operation + " (" + networkContext + "): " + e.getMessage(), 
                            "NETWORK_ERROR", e);
        
        // 网络错误可能需要重试或降级处理
        if (e instanceof java.net.SocketException) {
            PacketLogger.logWarning("Socket error detected, may need reconnection", "SOCKET_ERROR");
        }
    }
    
    /**
     * 处理文件操作异常
     */
    public void handleFileError(Exception e, String operation, String filePath) {
        PacketLogger.logError("File error in " + operation + " (" + filePath + "): " + e.getMessage(), 
                            "FILE_ERROR", e);
        
        // 文件错误可能需要清理或恢复操作
        if (e instanceof java.io.FileNotFoundException) {
            PacketLogger.logWarning("File not found: " + filePath, "FILE_NOT_FOUND");
        }
    }
    
    /**
     * 处理并发操作异常
     */
    public void handleConcurrencyError(Exception e, String operation, String threadInfo) {
        PacketLogger.logError("Concurrency error in " + operation + " (" + threadInfo + "): " + e.getMessage(), 
                            "CONCURRENCY_ERROR", e);
        
        // 并发错误可能需要同步或重试机制
        if (e instanceof java.util.ConcurrentModificationException) {
            PacketLogger.logWarning("Concurrent modification detected, may need synchronization", 
                              "CONCURRENT_MODIFICATION");
        }
    }
    
    /**
     * 处理事务回滚异常
     */
    public void handleTransactionRollback(SQLException originalError, SQLException rollbackError, 
                                        String operation, int batchSize) {
        // 记录原始错误
        PacketLogger.logError("Transaction failed in " + operation + " for batch of " + batchSize + 
                            " packets: " + originalError.getMessage(), "TRANSACTION_FAILED", originalError);
        
        // 记录回滚错误（如果有）
        if (rollbackError != null) {
            PacketLogger.logError("Failed to rollback transaction: " + rollbackError.getMessage(), 
                                "TRANSACTION_ROLLBACK_ERROR", rollbackError);
        } else {
            PacketLogger.logWarning("Transaction rollback failed", "TRANSACTION_ERROR");
        }
        
        // 记录SQL状态信息
        logSQLStateInfo(originalError);
    }
    
    /**
     * 处理内存不足错误（紧急情况）
     */
    private void handleOutOfMemoryError(OutOfMemoryError e, String operation) {
        // 紧急内存清理
        PacketLogger.logCritical("Out of memory error in " + operation + ": " + e.getMessage(), 
                               "OUT_OF_MEMORY");
        
        // 尝试紧急清理
        try {
            System.gc(); // 建议垃圾回收
            PacketLogger.logWarn("Emergency garbage collection triggered due to OutOfMemoryError", 
                              "EMERGENCY_GC");
        } catch (Exception gcEx) {
            // 即使GC失败也要记录
            PacketLogger.logError("Failed to trigger emergency GC: " + gcEx.getMessage(), 
                                "EMERGENCY_GC_FAILED", gcEx);
        }
        
        // 记录内存状态
        Runtime runtime = Runtime.getRuntime();
        long maxMemory = runtime.maxMemory();
        long totalMemory = runtime.totalMemory();
        long freeMemory = runtime.freeMemory();
        long usedMemory = totalMemory - freeMemory;
        
        PacketLogger.logCritical("Memory state - Max: " + (maxMemory / 1024 / 1024) + "MB, " +
                               "Total: " + (totalMemory / 1024 / 1024) + "MB, " +
                               "Used: " + (usedMemory / 1024 / 1024) + "MB, " +
                               "Free: " + (freeMemory / 1024 / 1024) + "MB", 
                               "MEMORY_STATE");
    }
    
    /**
     * 记录SQL状态信息
     */
    private void logSQLStateInfo(SQLException e) {
        String sqlState = e.getSQLState();
        int errorCode = e.getErrorCode();
        
        if (sqlState != null) {
            PacketLogger.logInfo("SQL State: " + sqlState + ", Error Code: " + errorCode, 
                              "SQL_STATE_INFO");
        }
        
        // 根据SQL状态提供建议
        if ("23000".equals(sqlState)) {
            // 完整性约束违反
            PacketLogger.logWarn("Integrity constraint violation detected", "SQL_CONSTRAINT_VIOLATION");
        } else if ("08000".equals(sqlState)) {
            // 连接异常
            PacketLogger.logWarning("Database connection error", "CONNECTION_ERROR");
        }
    }
    
    /**
     * 验证计数一致性
     */
    public boolean verifyCountConsistency(AtomicInteger counter, String counterName, 
                                        DatabaseManager dbManager) {
        try {
            int counterValue = counter.get();
            int dbCount = dbManager.getAllPackets().size();
            
            boolean consistent = (counterValue == dbCount);
            
            if (consistent) {
                PacketLogger.logInfo(counterName + " consistency verified: " + counterValue + 
                                  " (counter) == " + dbCount + " (database)", 
                                  "COUNT_CONSISTENCY_VERIFIED");
            } else {
                PacketLogger.logWarn(counterName + " inconsistency detected: " + counterValue + 
                                  " (counter) != " + dbCount + " (database)", 
                                  "COUNT_INCONSISTENCY");
                
                // 自动修复计数
                if (counterValue < dbCount) {
                    counter.set(dbCount);
                    PacketLogger.logInfo("Auto-corrected " + counterName + " from " + counterValue + 
                                      " to " + dbCount, "COUNT_AUTO_CORRECTED");
                }
            }
            
            return consistent;
            
        } catch (SQLException e) {
            handleDatabaseError(e, "count consistency verification", null, null, counterName);
            return false;
        }
    }
    
    /**
     * 安全关闭资源
     */
    public void safeClose(AutoCloseable resource, String resourceName) {
        if (resource != null) {
            try {
                resource.close();
                PacketLogger.logInfo("Resource closed successfully: " + resourceName, 
                                  "RESOURCE_CLOSED");
            } catch (Exception e) {
                handleGeneralError(e, "closing resource", resourceName);
            }
        }
    }
}