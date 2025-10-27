package com.Jshark.config.permission;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 配置权限控制功能演示类
 * 演示配置权限控制的各种功能
 */
public class ConfigPermissionDemo {
    
    public static void main(String[] args) {
        System.out.println("=== 配置权限控制功能演示 ===\n");
        
        // 创建权限管理器实例
        ConfigPermissionManager permissionManager = new ConfigPermissionManager();
        
        // 演示1: 基本权限检查
        demoBasicPermission(permissionManager);
        
        // 演示2: 权限管理操作
        demoPermissionManagement(permissionManager);
        
        // 演示3: 权限历史记录
        demoPermissionHistory(permissionManager);
        
        // 演示4: 权限统计分析
        demoPermissionStatistics(permissionManager);
        
        // 演示5: 权限报告生成
        demoPermissionReports(permissionManager);
        
        System.out.println("\n=== 配置权限控制功能演示完成 ===");
    }
    
    /**
     * 演示基本权限检查功能
     */
    private static void demoBasicPermission(ConfigPermissionManager permissionManager) {
        System.out.println("1. 基本权限检查演示:");
        System.out.println("-".repeat(50));
        
        // 启用权限控制
        permissionManager.enable();
        
        // 检查默认用户权限
        try {
            boolean adminCanRead = permissionManager.checkPermission("admin", "READ", "config");
            boolean adminCanWrite = permissionManager.checkPermission("admin", "WRITE", "config");
            boolean operatorCanWrite = permissionManager.checkPermission("operator", "WRITE", "config");
            boolean viewerCanWrite = permissionManager.checkPermission("viewer", "WRITE", "config");
            
            System.out.println("管理员读取配置权限: " + (adminCanRead ? "✓ 通过" : "✗ 拒绝"));
            System.out.println("管理员写入配置权限: " + (adminCanWrite ? "✓ 通过" : "✗ 拒绝"));
            System.out.println("操作员写入配置权限: " + (operatorCanWrite ? "✓ 通过" : "✗ 拒绝"));
            System.out.println("查看者写入配置权限: " + (viewerCanWrite ? "✓ 通过" : "✗ 拒绝"));
            
        } catch (ConfigPermissionException e) {
            System.out.println("权限检查异常: " + e.getMessage());
        }
        
        System.out.println();
    }
    
    /**
     * 演示权限管理操作
     */
    private static void demoPermissionManagement(ConfigPermissionManager permissionManager) {
        System.out.println("2. 权限管理操作演示:");
        System.out.println("-".repeat(50));
        
        // 添加新用户和权限
        permissionManager.addUserPermission("developer", "READ");
        permissionManager.addUserPermission("developer", "WRITE");
        permissionManager.addUserPermission("developer", "DELETE");
        
        // 检查新用户权限
        try {
            boolean devCanRead = permissionManager.checkPermission("developer", "READ", "config");
            boolean devCanWrite = permissionManager.checkPermission("developer", "WRITE", "config");
            boolean devCanDelete = permissionManager.checkPermission("developer", "DELETE", "config");
            
            System.out.println("开发者读取权限: " + (devCanRead ? "✓ 通过" : "✗ 拒绝"));
            System.out.println("开发者写入权限: " + (devCanWrite ? "✓ 通过" : "✗ 拒绝"));
            System.out.println("开发者删除权限: " + (devCanDelete ? "✓ 通过" : "✗ 拒绝"));
            
        } catch (ConfigPermissionException e) {
            System.out.println("权限检查异常: " + e.getMessage());
        }
        
        // 移除权限
        permissionManager.removeUserPermission("developer", "DELETE");
        
        try {
            boolean devCanDeleteAfter = permissionManager.checkPermission("developer", "DELETE", "config");
            System.out.println("移除删除权限后: " + (devCanDeleteAfter ? "✓ 通过" : "✗ 拒绝"));
            
        } catch (ConfigPermissionException e) {
            System.out.println("权限检查异常: " + e.getMessage());
        }
        
        // 获取用户权限列表
        Set<String> devPermissions = permissionManager.getUserPermissions("developer");
        System.out.println("开发者权限列表: " + devPermissions);
        
        // 获取所有用户
        Set<String> allUsers = permissionManager.getAllUsers();
        System.out.println("所有用户列表: " + allUsers);
        
        System.out.println();
    }
    
    /**
     * 演示权限历史记录功能
     */
    private static void demoPermissionHistory(ConfigPermissionManager permissionManager) {
        System.out.println("3. 权限历史记录演示:");
        System.out.println("-".repeat(50));
        
        // 执行一些权限检查操作来生成历史记录
        try {
            permissionManager.checkPermission("admin", "READ", "config");
            permissionManager.checkPermission("operator", "READ", "config");
            permissionManager.checkPermission("viewer", "READ", "config");
            permissionManager.checkPermission("developer", "WRITE", "config");
            
        } catch (ConfigPermissionException e) {
            System.out.println("权限检查异常: " + e.getMessage());
        }
        
        // 获取权限历史记录
        List<ConfigPermissionManager.PermissionRecord> history = permissionManager.getPermissionHistory();
        System.out.println("权限历史记录数量: " + history.size());
        
        // 显示最近5条记录
        System.out.println("最近5条权限记录:");
        int count = Math.min(5, history.size());
        for (int i = 0; i < count; i++) {
            ConfigPermissionManager.PermissionRecord record = history.get(i);
            System.out.printf("  %d. %s - %s - %s - %s%n", 
                i + 1, record.getUserId(), record.getOperation(), 
                record.getResource(), record.isGranted() ? "通过" : "拒绝");
        }
        
        // 搜索权限记录
        List<ConfigPermissionManager.PermissionRecord> adminRecords = 
            permissionManager.searchPermissionRecords("admin", null, null, 10);
        System.out.println("管理员权限记录数量: " + adminRecords.size());
        
        System.out.println();
    }
    
    /**
     * 演示权限统计分析功能
     */
    private static void demoPermissionStatistics(ConfigPermissionManager permissionManager) {
        System.out.println("4. 权限统计分析演示:");
        System.out.println("-".repeat(50));
        
        // 获取权限统计信息
        ConfigPermissionManager.PermissionStats stats = permissionManager.getPermissionStats();
        
        System.out.println("权限统计信息:");
        System.out.println("  总权限检查次数: " + stats.getTotalRequests());
        System.out.println("  权限通过次数: " + stats.getGrantedRequests());
        System.out.println("  权限拒绝次数: " + stats.getDeniedRequests());
        System.out.println("  通过率: " + String.format("%.2f%%", stats.getGrantRate()));
        System.out.println("  拒绝率: " + String.format("%.2f%%", 100 - stats.getGrantRate()));
        
        System.out.println("  用户统计:");
        for (Map.Entry<String, Integer> entry : stats.getUserStats().entrySet()) {
            String user = entry.getKey();
            int count = entry.getValue();
            System.out.printf("    %s: %d 次请求%n", user, count);
        }
        
        System.out.println("  操作统计:");
        for (Map.Entry<String, Integer> entry : stats.getOperationStats().entrySet()) {
            String operation = entry.getKey();
            int count = entry.getValue();
            System.out.printf("    %s: %d 次%n", operation, count);
        }
        
        System.out.println();
    }
    
    /**
     * 演示权限报告生成功能
     */
    private static void demoPermissionReports(ConfigPermissionManager permissionManager) {
        System.out.println("5. 权限报告生成演示:");
        System.out.println("-".repeat(50));
        
        // 生成权限报告
        String permissionReport = permissionManager.generatePermissionReport();
        System.out.println("权限报告:");
        System.out.println(permissionReport);
        
        // 生成权限状态报告
        String statusReport = permissionManager.getPermissionStatusReport();
        System.out.println("\n权限状态报告:");
        System.out.println(statusReport);
        
        System.out.println();
    }
}