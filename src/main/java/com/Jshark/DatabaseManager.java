package com.Jshark;

import java.io.File;
import java.sql.*;
import java.util.ArrayList;
import java.util.List;
public class DatabaseManager {
    private Connection connection;
    
    public DatabaseManager() throws SQLException {
        // 使用cache.db文件作为临时存储
        String dbPath = "cache.db";
        connection = DriverManager.getConnection("jdbc:sqlite:" + dbPath);
        
        // 设置数据库连接参数以优化性能
        connection.setAutoCommit(false); // 默认关闭自动提交
        
        PacketLogger.logInfo("DatabaseManager initialized with database: " + dbPath, "DATABASE_INIT");
        
        initializeDatabase();
    }
    
    private void initializeDatabase() throws SQLException {
        String createTableSql = """
            CREATE TABLE IF NOT EXISTS packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                number INTEGER NOT NULL UNIQUE,  -- 添加唯一约束防止重复
                timestamp BIGINT NOT NULL,
                time_str TEXT NOT NULL,
                source TEXT NOT NULL,
                destination TEXT NOT NULL,
                protocol TEXT NOT NULL,
                length INTEGER NOT NULL,
                info TEXT,
                details TEXT,
                raw_data BLOB,
                unique_id TEXT UNIQUE,           -- 添加唯一标识符字段
                processing_status TEXT,          -- 添加处理状态字段
                processing_start_time BIGINT,    -- 添加处理开始时间
                processing_end_time BIGINT,      -- 添加处理结束时间
                processing_thread TEXT           -- 添加处理线程信息
            );
        """;
        
        try (Statement stmt = connection.createStatement()) {
            stmt.execute(createTableSql);
            connection.commit();
            PacketLogger.logInfo("Database table initialized successfully", "DATABASE_INIT");
            
            // 检查并修复表结构
            fixTableStructureIfNeeded();
            
        } catch (SQLException e) {
            connection.rollback();
            PacketLogger.logError("Failed to initialize database table: " + e.getMessage(), "DATABASE_INIT", e);
            throw e;
        }
    }
    
    /**
     * 检查并修复表结构
     */
    private void fixTableStructureIfNeeded() throws SQLException {
        String[] requiredColumns = {
            "unique_id", "processing_status", "processing_start_time", 
            "processing_end_time", "processing_thread"
        };
        
        for (String column : requiredColumns) {
            if (!columnExists(column)) {
                PacketLogger.logWarn("Missing column detected: " + column + ", attempting to fix table structure", "DATABASE_FIX");
                addColumnToTable(column);
            }
        }
    }
    
    /**
     * 检查字段是否存在
     */
    private boolean columnExists(String columnName) throws SQLException {
        try (Statement stmt = connection.createStatement()) {
            // 尝试查询该字段，如果字段不存在会抛出异常
            String testQuery = String.format("SELECT %s FROM packets LIMIT 1", columnName);
            try {
                stmt.executeQuery(testQuery);
                return true;
            } catch (SQLException e) {
                return false;
            }
        }
    }
    
    /**
     * 向表中添加字段
     */
    private void addColumnToTable(String columnName) throws SQLException {
        String alterSql = getAlterSqlForColumn(columnName);
        
        if (alterSql != null) {
            try (Statement stmt = connection.createStatement()) {
                stmt.execute(alterSql);
                connection.commit();
                PacketLogger.logInfo("Successfully added column: " + columnName, "DATABASE_FIX");
            } catch (SQLException e) {
                PacketLogger.logError("Failed to add column " + columnName + ": " + e.getMessage(), "DATABASE_FIX", e);
                throw e;
            }
        }
    }
    
    /**
     * 根据字段名生成对应的ALTER TABLE SQL语句
     */
    private String getAlterSqlForColumn(String columnName) {
        switch (columnName) {
            case "unique_id":
                return "ALTER TABLE packets ADD COLUMN unique_id TEXT";
            case "processing_status":
                return "ALTER TABLE packets ADD COLUMN processing_status TEXT";
            case "processing_start_time":
                return "ALTER TABLE packets ADD COLUMN processing_start_time BIGINT";
            case "processing_end_time":
                return "ALTER TABLE packets ADD COLUMN processing_end_time BIGINT";
            case "processing_thread":
                return "ALTER TABLE packets ADD COLUMN processing_thread TEXT";
            default:
                return null;
        }
    }
    
    // 批量插入相关变量
    private static final int BATCH_SIZE = 100;
    private PreparedStatement batchInsertStmt;
    private int batchCount = 0;
    
    public void insertPacket(PacketInfo packetInfo) throws SQLException {
        if (batchInsertStmt == null) {
            String insertSql = """
                INSERT OR IGNORE INTO packets (number, timestamp, time_str, source, destination, protocol, length, info, details, raw_data, unique_id, processing_status, processing_start_time, processing_end_time, processing_thread)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
            """;
            batchInsertStmt = connection.prepareStatement(insertSql);
        }
        
        try {
            batchInsertStmt.setInt(1, packetInfo.getNumber());
            batchInsertStmt.setLong(2, packetInfo.getTimestamp());
            batchInsertStmt.setString(3, packetInfo.getTimeStr());
            batchInsertStmt.setString(4, packetInfo.getSource());
            batchInsertStmt.setString(5, packetInfo.getDestination());
            batchInsertStmt.setString(6, packetInfo.getProtocol());
            batchInsertStmt.setInt(7, packetInfo.getLength());
            batchInsertStmt.setString(8, packetInfo.getInfo());
            batchInsertStmt.setString(9, packetInfo.getDetails());
            
            // 设置原始数据
            if (packetInfo.getRawData() != null) {
                batchInsertStmt.setBytes(10, packetInfo.getRawData());
            } else {
                batchInsertStmt.setNull(10, java.sql.Types.BLOB);
            }
            
            // 设置追踪字段
            batchInsertStmt.setString(11, packetInfo.getUniqueId());
            batchInsertStmt.setString(12, packetInfo.getProcessingStatus());
            batchInsertStmt.setLong(13, packetInfo.getProcessingStartTime());
            batchInsertStmt.setLong(14, packetInfo.getProcessingEndTime());
            batchInsertStmt.setString(15, packetInfo.getProcessingThread());
            
            batchInsertStmt.addBatch();
            batchCount++;
            
            PacketLogger.logDatabaseOperation("BATCH_INSERT", packetInfo.getNumber(), true);
            PacketLogger.logPacketTrace(packetInfo.getNumber(), "DATABASE_INSERT_QUEUED", packetInfo.getTrackingInfo());
            
            // 达到批量大小时提交
            if (batchCount >= BATCH_SIZE) {
                flushBatch();
            }
        } catch (SQLException e) {
            PacketLogger.logError("Failed to add packet " + packetInfo.getNumber() + " to batch: " + e.getMessage(), 
                                "DATABASE_BATCH_INSERT", e);
            throw e;
        }
    }
    
    // 强制提交当前批次
    public void flushBatch() throws SQLException {
        if (batchInsertStmt != null && batchCount > 0) {
            try {
                // 开始事务
                connection.setAutoCommit(false);
                
                int[] results = batchInsertStmt.executeBatch();
                connection.commit();
                
                int successCount = 0;
                int ignoreCount = 0;
                for (int result : results) {
                    if (result == Statement.SUCCESS_NO_INFO || result >= 0) {
                        successCount++;
                    } else if (result == Statement.EXECUTE_FAILED) {
                        ignoreCount++;
                    }
                }
                
                PacketLogger.logInfo("Batch flush completed - Success: " + successCount + ", Ignored: " + ignoreCount + ", Total: " + batchCount, 
                                   "DATABASE_BATCH_FLUSH");
                
                // 验证事务一致性
                if (successCount + ignoreCount != batchCount) {
                    PacketLogger.logWarn("Batch count mismatch - Expected: " + batchCount + ", Processed: " + (successCount + ignoreCount), 
                                       "DATABASE_BATCH_CONSISTENCY");
                }
                
                batchCount = 0;
                
                // 恢复自动提交
                connection.setAutoCommit(true);
                
            } catch (SQLException e) {
                // 事务回滚
                try {
                    connection.rollback();
                    PacketLogger.logWarn("Batch transaction rolled back due to error", "DATABASE_BATCH_ROLLBACK");
                } catch (SQLException rollbackEx) {
                    PacketLogger.logError("Failed to rollback batch transaction: " + rollbackEx.getMessage(), 
                                       "DATABASE_BATCH_ROLLBACK_ERROR", rollbackEx);
                }
                PacketLogger.logWarning("Failed to flush batch to database: " + e.getMessage(), "BATCH_FLUSH_ERROR");
                throw e;
            }
        }
    }
    
    // 完成批量插入，恢复自动提交
    public void finishBatch() throws SQLException {
        try {
            flushBatch();
            if (batchInsertStmt != null) {
                batchInsertStmt.close();
                batchInsertStmt = null;
            }
            // 确保连接处于自动提交模式
            connection.setAutoCommit(true);
            PacketLogger.logInfo("Batch processing finished", "DATABASE_BATCH_FINISH");
        } catch (SQLException e) {
            PacketLogger.logError("Failed to finish batch: " + e.getMessage(), "DATABASE_BATCH_FINISH", e);
            throw e;
        }
    }
    
    public List<PacketInfo> getAllPackets() throws SQLException {
        List<PacketInfo> packets = new ArrayList<>();
        String querySql = "SELECT * FROM packets ORDER BY number";
        
        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery(querySql)) {
            
            int count = 0;
            while (rs.next()) {
                PacketInfo packetInfo = new PacketInfo();
                packetInfo.setNumber(rs.getInt("number"));
                packetInfo.setTimestamp(rs.getLong("timestamp"));
                packetInfo.setTimeStr(rs.getString("time_str"));
                packetInfo.setSource(rs.getString("source"));
                packetInfo.setDestination(rs.getString("destination"));
                packetInfo.setProtocol(rs.getString("protocol"));
                packetInfo.setLength(rs.getInt("length"));
                packetInfo.setInfo(rs.getString("info"));
                packetInfo.setDetails(rs.getString("details"));
                
                // 设置原始数据包数据
                packetInfo.setRawData(rs.getBytes("raw_data"));
                
                // 设置追踪字段
                packetInfo.setUniqueId(rs.getString("unique_id"));
                packetInfo.setProcessingStatus(rs.getString("processing_status"));
                packetInfo.setProcessingStartTime(rs.getLong("processing_start_time"));
                packetInfo.setProcessingEndTime(rs.getLong("processing_end_time"));
                packetInfo.setProcessingThread(rs.getString("processing_thread"));
                
                packets.add(packetInfo);
                count++;
            }
            
            PacketLogger.logInfo("Retrieved " + count + " packets from database", "DATABASE_QUERY");
            
        } catch (SQLException e) {
            PacketLogger.logError("Failed to get all packets: " + e.getMessage(), "DATABASE_QUERY", e);
            throw e;
        }
        
        return packets;
    }
    
    public PacketInfo getPacketById(int id) throws SQLException {
        String querySql = "SELECT * FROM packets WHERE number = ?";
        
        try (PreparedStatement pstmt = connection.prepareStatement(querySql)) {
            pstmt.setInt(1, id);
            
            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
                    PacketInfo packetInfo = new PacketInfo();
                    packetInfo.setNumber(rs.getInt("number"));
                    packetInfo.setTimestamp(rs.getLong("timestamp"));
                    packetInfo.setTimeStr(rs.getString("time_str"));
                    packetInfo.setSource(rs.getString("source"));
                    packetInfo.setDestination(rs.getString("destination"));
                    packetInfo.setProtocol(rs.getString("protocol"));
                    packetInfo.setLength(rs.getInt("length"));
                    packetInfo.setInfo(rs.getString("info"));
                    packetInfo.setDetails(rs.getString("details"));
                    
                    // 设置原始数据包数据
                    packetInfo.setRawData(rs.getBytes("raw_data"));
                    
                    return packetInfo;
                }
            }
        }
        
        return null;
    }
    
    // 检查数据包是否已经存在于数据库中
    public boolean packetExists(int packetNumber) throws SQLException {
        String querySql = "SELECT COUNT(*) FROM packets WHERE number = ?";
        
        try (PreparedStatement pstmt = connection.prepareStatement(querySql)) {
            pstmt.setInt(1, packetNumber);
            
            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
                    boolean exists = rs.getInt(1) > 0;
                    PacketLogger.logDatabaseOperation("EXISTS_CHECK", packetNumber, exists);
                    return exists;
                }
            }
        } catch (SQLException e) {
            PacketLogger.logError("Failed to check packet existence for number " + packetNumber + ": " + e.getMessage(), 
                                "DATABASE_EXISTS_CHECK", e);
            throw e;
        }
        
        return false;
    }
    
    public void clearPackets() throws SQLException {
        String deleteSql = "DELETE FROM packets";
        
        try {
            // 开始事务
            connection.setAutoCommit(false);
            
            try (Statement stmt = connection.createStatement()) {
                int deletedCount = stmt.executeUpdate(deleteSql);
                connection.commit();
                PacketLogger.logInfo("Cleared " + deletedCount + " packets from database", "DATABASE_CLEAR");
            }
            
            // 恢复自动提交
            connection.setAutoCommit(true);
            
        } catch (SQLException e) {
            // 事务回滚
            try {
                connection.rollback();
                PacketLogger.logWarn("Clear packets transaction rolled back due to error", "DATABASE_CLEAR_ROLLBACK");
            } catch (SQLException rollbackEx) {
                PacketLogger.logError("Failed to rollback clear transaction: " + rollbackEx.getMessage(), 
                                   "DATABASE_CLEAR_ROLLBACK_ERROR", rollbackEx);
            }
            PacketLogger.logWarning("Failed to clear packets from database: " + e.getMessage(), "DATABASE_CLEAR_ERROR");
            throw e;
        }
    }
    
    // 添加事务性数据包插入方法
    public boolean insertPacketTransactional(PacketInfo packetInfo) throws SQLException {
        try {
            // 开始事务
            connection.setAutoCommit(false);
            
            // 检查数据包是否已存在
            if (packetExists(packetInfo.getNumber())) {
                PacketLogger.logWarn("Packet " + packetInfo.getNumber() + " already exists, skipping insert", 
                                   "DATABASE_INSERT_SKIP");
                connection.rollback();
                return false;
            }
            
            // 插入数据包
            String insertSql = "INSERT OR IGNORE INTO packets (number, timestamp, time_str, source, destination, protocol, length, info, details, raw_data, unique_id, processing_status, processing_start_time, processing_end_time, processing_thread) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
            
            try (PreparedStatement pstmt = connection.prepareStatement(insertSql)) {
                pstmt.setInt(1, packetInfo.getNumber());
                pstmt.setLong(2, packetInfo.getTimestamp());
                pstmt.setString(3, packetInfo.getTimeStr());
                pstmt.setString(4, packetInfo.getSource());
                pstmt.setString(5, packetInfo.getDestination());
                pstmt.setString(6, packetInfo.getProtocol());
                pstmt.setInt(7, packetInfo.getLength());
                pstmt.setString(8, packetInfo.getInfo());
                pstmt.setString(9, packetInfo.getDetails());
                pstmt.setBytes(10, packetInfo.getRawData());
                pstmt.setString(11, packetInfo.getUniqueId());
                pstmt.setString(12, packetInfo.getProcessingStatus());
                pstmt.setLong(13, packetInfo.getProcessingStartTime());
                pstmt.setLong(14, packetInfo.getProcessingEndTime());
                pstmt.setString(15, packetInfo.getProcessingThread());
                
                int result = pstmt.executeUpdate();
                
                if (result > 0) {
                    connection.commit();
                    PacketLogger.logDatabaseOperation("TRANSACTIONAL_INSERT", packetInfo.getNumber(), true);
                    return true;
                } else {
                    connection.rollback();
                    PacketLogger.logWarn("Transactional insert failed for packet " + packetInfo.getNumber(), 
                                       "DATABASE_TRANSACTIONAL_INSERT_FAILED");
                    return false;
                }
            }
            
        } catch (SQLException e) {
            // 事务回滚
            try {
                connection.rollback();
                PacketLogger.logWarn("Transactional insert rolled back for packet " + packetInfo.getNumber(), 
                                   "DATABASE_TRANSACTIONAL_ROLLBACK");
            } catch (SQLException rollbackEx) {
                PacketLogger.logError("Failed to rollback transactional insert: " + rollbackEx.getMessage(), 
                                   "DATABASE_TRANSACTIONAL_ROLLBACK_ERROR", rollbackEx);
            }
            PacketLogger.logError("Failed to insert packet " + packetInfo.getNumber() + " transactionally: " + e.getMessage(), 
                                "DATABASE_TRANSACTIONAL_INSERT", e);
            throw e;
        } finally {
            // 恢复自动提交
            try {
                connection.setAutoCommit(true);
            } catch (SQLException autoCommitEx) {
                PacketLogger.logError("Failed to restore auto-commit: " + autoCommitEx.getMessage(), 
                                   "DATABASE_AUTOCOMMIT_RESTORE_ERROR", autoCommitEx);
            }
        }
    }
    
    // 添加批量事务验证方法
    public boolean verifyBatchConsistency() throws SQLException {
        String countSql = "SELECT COUNT(*) FROM packets";
        String maxNumberSql = "SELECT MAX(number) FROM packets";
        
        try (Statement stmt = connection.createStatement()) {
            // 获取总记录数
            try (ResultSet rs = stmt.executeQuery(countSql)) {
                if (rs.next()) {
                    int totalCount = rs.getInt(1);
                    
                    // 获取最大编号
                    try (ResultSet maxRs = stmt.executeQuery(maxNumberSql)) {
                        if (maxRs.next()) {
                            int maxNumber = maxRs.getInt(1);
                            
                            // 验证一致性：最大编号应该等于总记录数（如果编号从1开始连续）
                            boolean consistent = (maxNumber == totalCount);
                            
                            if (!consistent) {
                                PacketLogger.logWarn("Database consistency issue detected - Max number: " + maxNumber + ", Total count: " + totalCount, 
                                                   "DATABASE_CONSISTENCY_CHECK");
                            } else {
                                PacketLogger.logInfo("Database consistency verified - Max number: " + maxNumber + ", Total count: " + totalCount, 
                                                   "DATABASE_CONSISTENCY_CHECK");
                            }
                            
                            return consistent;
                        }
                    }
                }
            }
        } catch (SQLException e) {
            PacketLogger.logError("Failed to verify database consistency: " + e.getMessage(), 
                                "DATABASE_CONSISTENCY_CHECK", e);
            throw e;
        }
        
        return false;
    }
    
    public void close() throws SQLException {
        try {
            if (batchInsertStmt != null) {
                finishBatch();
            }
            
            if (connection != null && !connection.isClosed()) {
                connection.close();
                PacketLogger.logInfo("Database connection closed", "DATABASE_CLOSE");
            }
        } catch (SQLException e) {
            PacketLogger.logError("Failed to close database connection: " + e.getMessage(), "DATABASE_CLOSE", e);
            throw e;
        }
    }
    
    // 获取数据包的原始字节数据
    public byte[] getPacketRawData(int packetNumber) throws SQLException {
        String querySql = "SELECT raw_data FROM packets WHERE number = ?";
        
        try (PreparedStatement pstmt = connection.prepareStatement(querySql)) {
            pstmt.setInt(1, packetNumber);
            
            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
                    return rs.getBytes("raw_data");
                }
            }
        }
        
        return null;
    }
    
    // 从外部数据库文件加载数据包
    public List<PacketInfo> loadPacketsFromDatabase(String dbFilePath) throws SQLException {
        List<PacketInfo> packets = new ArrayList<>();
        
        // 创建临时连接来读取外部数据库文件
        try (Connection externalConnection = DriverManager.getConnection("jdbc:sqlite:" + dbFilePath)) {
            String querySql = "SELECT * FROM packets ORDER BY number";
            
            try (Statement stmt = externalConnection.createStatement();
                 ResultSet rs = stmt.executeQuery(querySql)) {
                
                while (rs.next()) {
                    PacketInfo packetInfo = new PacketInfo();
                    packetInfo.setNumber(rs.getInt("number"));
                    packetInfo.setTimestamp(rs.getLong("timestamp"));
                    packetInfo.setTimeStr(rs.getString("time_str"));
                    packetInfo.setSource(rs.getString("source"));
                    packetInfo.setDestination(rs.getString("destination"));
                    packetInfo.setProtocol(rs.getString("protocol"));
                    packetInfo.setLength(rs.getInt("length"));
                    packetInfo.setInfo(rs.getString("info"));
                    packetInfo.setDetails(rs.getString("details"));
                    
                    // 设置原始数据包数据
                    packetInfo.setRawData(rs.getBytes("raw_data"));
                    
                    packets.add(packetInfo);
                }
            }
        }
        
        return packets;
    }
    
    // 获取数据包总数（不加载所有数据包到内存）
    public int getPacketCount() throws SQLException {
        String querySql = "SELECT COUNT(*) FROM packets";
        
        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery(querySql)) {
            if (rs.next()) {
                return rs.getInt(1);
            }
        }
        
        return 0;
    }
    
    // 检查数据库文件是否有效
    public boolean isValidDatabaseFile(String dbFilePath) {
        File dbFile = new File(dbFilePath);
        if (!dbFile.exists() || !dbFile.isFile()) {
            return false;
        }
        
        try (Connection testConnection = DriverManager.getConnection("jdbc:sqlite:" + dbFilePath)) {
            // 检查是否包含packets表
            String checkTableSql = "SELECT name FROM sqlite_master WHERE type='table' AND name='packets'";
            try (Statement stmt = testConnection.createStatement();
                 ResultSet rs = stmt.executeQuery(checkTableSql)) {
                return rs.next(); // 如果找到packets表，则返回true
            }
        } catch (SQLException e) {
            return false;
        }
    }
}