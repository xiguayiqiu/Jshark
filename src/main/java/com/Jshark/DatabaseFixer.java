package com.Jshark;

import java.sql.*;

/**
 * 数据库修复工具 - 用于修复表结构不匹配问题
 */
public class DatabaseFixer {
    
    /**
     * 检查并修复packets表结构
     */
    public static void fixPacketsTableStructure() {
        System.out.println("开始检查并修复packets表结构...");
        
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:cache.db")) {
            
            // 检查表是否存在
            if (!tableExists(connection, "packets")) {
                System.out.println("packets表不存在，需要重新创建...");
                recreatePacketsTable(connection);
                return;
            }
            
            // 检查缺失的字段
            String[] requiredColumns = {
                "unique_id", "processing_status", "processing_start_time", 
                "processing_end_time", "processing_thread"
            };
            
            boolean needsFix = false;
            for (String column : requiredColumns) {
                if (!columnExists(connection, "packets", column)) {
                    System.out.println("发现缺失字段: " + column);
                    needsFix = true;
                }
            }
            
            if (needsFix) {
                System.out.println("检测到表结构不完整，开始修复...");
                fixTableStructure(connection);
                System.out.println("表结构修复完成！");
            } else {
                System.out.println("表结构完整，无需修复。");
            }
            
        } catch (SQLException e) {
            System.err.println("修复表结构时出错: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    /**
     * 检查表是否存在
     */
    private static boolean tableExists(Connection connection, String tableName) throws SQLException {
        String sql = "SELECT name FROM sqlite_master WHERE type='table' AND name=?" ;
        try (PreparedStatement pstmt = connection.prepareStatement(sql)) {
            pstmt.setString(1, tableName);
            try (ResultSet rs = pstmt.executeQuery()) {
                return rs.next();
            }
        }
    }
    
    /**
     * 检查字段是否存在
     */
    private static boolean columnExists(Connection connection, String tableName, String columnName) throws SQLException {
        try (Statement stmt = connection.createStatement()) {
            // 尝试查询该字段，如果字段不存在会抛出异常
            String testQuery = String.format("SELECT %s FROM %s LIMIT 1", columnName, tableName);
            try {
                stmt.executeQuery(testQuery);
                return true;
            } catch (SQLException e) {
                return false;
            }
        }
    }
    
    /**
     * 重新创建packets表
     */
    private static void recreatePacketsTable(Connection connection) throws SQLException {
        String dropTableSql = "DROP TABLE IF EXISTS packets";
        String createTableSql = """
            CREATE TABLE packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                number INTEGER NOT NULL UNIQUE,
                timestamp BIGINT NOT NULL,
                time_str TEXT NOT NULL,
                source TEXT NOT NULL,
                destination TEXT NOT NULL,
                protocol TEXT NOT NULL,
                length INTEGER NOT NULL,
                info TEXT,
                details TEXT,
                raw_data BLOB,
                unique_id TEXT UNIQUE,
                processing_status TEXT,
                processing_start_time BIGINT,
                processing_end_time BIGINT,
                processing_thread TEXT
            )
            """;
        
        try (Statement stmt = connection.createStatement()) {
            stmt.execute(dropTableSql);
            stmt.execute(createTableSql);
            connection.commit();
            System.out.println("packets表重新创建成功！");
        }
    }
    
    /**
     * 修复表结构 - 添加缺失的字段
     */
    private static void fixTableStructure(Connection connection) throws SQLException {
        // 对于UNIQUE约束的字段，需要特殊处理
        String[] alterSqls = {
            "ALTER TABLE packets ADD COLUMN unique_id TEXT",
            "ALTER TABLE packets ADD COLUMN processing_status TEXT",
            "ALTER TABLE packets ADD COLUMN processing_start_time BIGINT",
            "ALTER TABLE packets ADD COLUMN processing_end_time BIGINT",
            "ALTER TABLE packets ADD COLUMN processing_thread TEXT"
        };
        
        try (Statement stmt = connection.createStatement()) {
            // 检查是否在自动提交模式
            boolean autoCommit = connection.getAutoCommit();
            if (autoCommit) {
                connection.setAutoCommit(false);
            }
            
            for (String sql : alterSqls) {
                try {
                    stmt.execute(sql);
                    System.out.println("执行SQL: " + sql);
                } catch (SQLException e) {
                    // 如果字段已存在，忽略错误
                    if (!e.getMessage().contains("duplicate column name")) {
                        System.out.println("执行SQL失败: " + sql + " - 错误: " + e.getMessage());
                        // 对于unique_id字段的特殊处理
                        if (sql.contains("unique_id")) {
                            System.out.println("注意: unique_id字段无法添加UNIQUE约束，将添加普通字段");
                            // 尝试添加不带UNIQUE约束的字段
                            String fallbackSql = "ALTER TABLE packets ADD COLUMN unique_id TEXT";
                            try {
                                stmt.execute(fallbackSql);
                                System.out.println("执行备用SQL: " + fallbackSql);
                            } catch (SQLException e2) {
                                System.out.println("备用SQL也失败: " + e2.getMessage());
                            }
                        }
                    }
                }
            }
            
            if (!autoCommit) {
                connection.commit();
            }
            
            // 恢复原来的自动提交设置
            if (autoCommit) {
                connection.setAutoCommit(true);
            }
        }
    }
    
    /**
     * 备份当前数据库
     */
    public static void backupDatabase() {
        System.out.println("开始备份数据库...");
        
        try (Connection connection = DriverManager.getConnection("jdbc:sqlite:cache.db")) {
            String backupFile = "cache_backup_" + System.currentTimeMillis() + ".db";
            
            String backupSql = String.format("VACUUM INTO '%s'", backupFile);
            
            try (Statement stmt = connection.createStatement()) {
                stmt.execute(backupSql);
                System.out.println("数据库备份完成: " + backupFile);
            }
            
        } catch (SQLException e) {
            System.err.println("备份数据库时出错: " + e.getMessage());
        }
    }
    
    /**
     * 主方法 - 用于独立运行修复工具
     */
    public static void main(String[] args) {
        System.out.println("=== JShark 数据库修复工具 ===");
        
        // 不备份数据库（根据用户要求）
        System.out.println("跳过数据库备份（用户配置）");
        
        // 修复表结构
        fixPacketsTableStructure();
        
        System.out.println("=== 修复完成 ===");
    }
}