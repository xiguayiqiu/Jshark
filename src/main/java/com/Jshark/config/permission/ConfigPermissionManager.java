package com.Jshark.config.permission;
import java.util.*;

/**
 * 配置权限管理器类
 */
public class ConfigPermissionManager {
    
    /**
     * 权限记录类
     */
    public static class PermissionRecord {
        private final String userId;
        private final String operation;
        private final String resource;
        private final boolean granted;
        private final String reason;
        private final long timestamp;
        
        public PermissionRecord(String userId, String operation, String resource, 
                               boolean granted, String reason) {
            this.userId = userId;
            this.operation = operation;
            this.resource = resource;
            this.granted = granted;
            this.reason = reason;
            this.timestamp = System.currentTimeMillis();
        }
        
        // Getters
        public String getUserId() { return userId; }
        public String getOperation() { return operation; }
        public String getResource() { return resource; }
        public boolean isGranted() { return granted; }
        public String getReason() { return reason; }
        public long getTimestamp() { return timestamp; }
        
        @Override
        public String toString() {
            return String.format("PermissionRecord{userId='%s', operation='%s', resource='%s', " +
                               "granted=%s, reason='%s', timestamp=%d}", 
                               userId, operation, resource, granted, reason, timestamp);
        }
    }
    
    /**
     * 权限统计类
     */
    public static class PermissionStats {
        private int totalRequests;
        private int grantedRequests;
        private int deniedRequests;
        private Map<String, Integer> operationStats;
        private Map<String, Integer> userStats;
        
        public PermissionStats() {
            this.totalRequests = 0;
            this.grantedRequests = 0;
            this.deniedRequests = 0;
            this.operationStats = new HashMap<>();
            this.userStats = new HashMap<>();
        }
        
        public void addRecord(PermissionRecord record) {
            totalRequests++;
            if (record.isGranted()) {
                grantedRequests++;
            } else {
                deniedRequests++;
            }
            
            // 更新操作统计
            operationStats.merge(record.getOperation(), 1, Integer::sum);
            
            // 更新用户统计
            userStats.merge(record.getUserId(), 1, Integer::sum);
        }
        
        // Getters
        public int getTotalRequests() { return totalRequests; }
        public int getGrantedRequests() { return grantedRequests; }
        public int getDeniedRequests() { return deniedRequests; }
        public double getGrantRate() { 
            return totalRequests > 0 ? (double) grantedRequests / totalRequests * 100 : 0.0; 
        }
        public Map<String, Integer> getOperationStats() { return new HashMap<>(operationStats); }
        public Map<String, Integer> getUserStats() { return new HashMap<>(userStats); }
        
        @Override
        public String toString() {
            return String.format("PermissionStats{total=%d, granted=%d, denied=%d, grantRate=%.2f%%}",
                               totalRequests, grantedRequests, deniedRequests, getGrantRate());
        }
    }
    
    private final Map<String, Set<String>> userPermissions; // 用户权限映射
    private final List<PermissionRecord> permissionHistory; // 权限历史记录
    private final PermissionStats stats; // 权限统计
    private boolean enabled;
    
    /**
     * 构造函数
     */
    public ConfigPermissionManager() {
        this.userPermissions = new HashMap<>();
        this.permissionHistory = new ArrayList<>();
        this.stats = new PermissionStats();
        this.enabled = false;
        
        // 初始化默认权限
        initializeDefaultPermissions();
    }
    
    /**
     * 初始化默认权限
     */
    private void initializeDefaultPermissions() {
        // 为admin用户添加所有权限
        Set<String> adminPermissions = new HashSet<>(Arrays.asList(
            "READ_CONFIG", "WRITE_CONFIG", "DELETE_CONFIG", "ENCRYPT_CONFIG", 
            "DECRYPT_CONFIG", "CREATE_BACKUP", "RESTORE_BACKUP", "VIEW_AUDIT"
        ));
        userPermissions.put("admin", adminPermissions);
        
        // 为operator用户添加基本权限
        Set<String> operatorPermissions = new HashSet<>(Arrays.asList(
            "READ_CONFIG", "CREATE_BACKUP", "VIEW_AUDIT"
        ));
        userPermissions.put("operator", operatorPermissions);
        
        // 为viewer用户添加只读权限
        Set<String> viewerPermissions = new HashSet<>(Arrays.asList(
            "READ_CONFIG", "VIEW_AUDIT"
        ));
        userPermissions.put("viewer", viewerPermissions);
    }
    
    /**
     * 启用权限控制
     */
    public void enable() {
        this.enabled = true;
    }
    
    /**
     * 禁用权限控制
     */
    public void disable() {
        this.enabled = false;
    }
    
    /**
     * 检查权限控制是否启用
     */
    public boolean isEnabled() {
        return enabled;
    }
    
    /**
     * 检查用户权限
     */
    public boolean checkPermission(String userId, String operation, String resource) 
            throws ConfigPermissionException {
        
        if (!enabled) {
            // 如果权限控制未启用，默认允许所有操作
            PermissionRecord record = new PermissionRecord(userId, operation, resource, 
                                                         true, "权限控制未启用");
            permissionHistory.add(record);
            stats.addRecord(record);
            return true;
        }
        
        // 检查用户是否存在
        if (!userPermissions.containsKey(userId)) {
            PermissionRecord record = new PermissionRecord(userId, operation, resource, 
                                                         false, "用户不存在");
            permissionHistory.add(record);
            stats.addRecord(record);
            throw new ConfigPermissionException("用户 '" + userId + "' 不存在");
        }
        
        // 检查权限
        Set<String> userPerms = userPermissions.get(userId);
        boolean hasPermission = userPerms.contains(operation);
        
        String reason = hasPermission ? "权限验证通过" : "权限不足";
        PermissionRecord record = new PermissionRecord(userId, operation, resource, 
                                                     hasPermission, reason);
        permissionHistory.add(record);
        stats.addRecord(record);
        
        if (!hasPermission) {
            throw new ConfigPermissionException("用户 '" + userId + "' 没有执行 '" + 
                                               operation + "' 操作的权限");
        }
        
        return true;
    }
    
    /**
     * 添加用户权限
     */
    public void addUserPermission(String userId, String permission) {
        userPermissions.computeIfAbsent(userId, k -> new HashSet<>()).add(permission);
    }
    
    /**
     * 移除用户权限
     */
    public void removeUserPermission(String userId, String permission) {
        if (userPermissions.containsKey(userId)) {
            userPermissions.get(userId).remove(permission);
        }
    }
    
    /**
     * 获取用户权限列表
     */
    public Set<String> getUserPermissions(String userId) {
        return new HashSet<>(userPermissions.getOrDefault(userId, new HashSet<>()));
    }
    
    /**
     * 获取所有用户列表
     */
    public Set<String> getAllUsers() {
        return new HashSet<>(userPermissions.keySet());
    }
    
    /**
     * 获取权限历史记录
     */
    public List<PermissionRecord> getPermissionHistory() {
        return new ArrayList<>(permissionHistory);
    }
    
    /**
     * 获取权限统计信息
     */
    public PermissionStats getPermissionStats() {
        return stats;
    }
    
    /**
     * 清空权限历史记录
     */
    public void clearPermissionHistory() {
        permissionHistory.clear();
    }
    
    /**
     * 搜索权限记录
     */
    public List<PermissionRecord> searchPermissionRecords(String userId, String operation, 
                                                          Boolean granted, int limit) {
        List<PermissionRecord> result = new ArrayList<>();
        
        for (int i = permissionHistory.size() - 1; i >= 0 && result.size() < limit; i--) {
            PermissionRecord record = permissionHistory.get(i);
            
            boolean match = true;
            if (userId != null && !record.getUserId().equals(userId)) {
                match = false;
            }
            if (operation != null && !record.getOperation().equals(operation)) {
                match = false;
            }
            if (granted != null && record.isGranted() != granted) {
                match = false;
            }
            
            if (match) {
                result.add(record);
            }
        }
        
        return result;
    }
    
    /**
     * 生成权限报告
     */
    public String generatePermissionReport() {
        StringBuilder report = new StringBuilder();
        report.append("=== 配置权限控制报告 ===\n");
        report.append("状态: ").append(enabled ? "已启用" : "已禁用").append("\n");
        report.append("\n权限统计信息:\n");
        report.append(stats.toString()).append("\n");
        
        report.append("\n用户权限分布:\n");
        for (Map.Entry<String, Integer> entry : stats.getUserStats().entrySet()) {
            report.append(String.format("  %s: %d 次请求\n", entry.getKey(), entry.getValue()));
        }
        
        report.append("\n操作统计:\n");
        for (Map.Entry<String, Integer> entry : stats.getOperationStats().entrySet()) {
            report.append(String.format("  %s: %d 次\n", entry.getKey(), entry.getValue()));
        }
        
        report.append("\n最近权限记录 (最多10条):\n");
        List<PermissionRecord> recentRecords = searchPermissionRecords(null, null, null, 10);
        for (PermissionRecord record : recentRecords) {
            report.append("  ").append(record.toString()).append("\n");
        }
        
        return report.toString();
    }
    
    /**
     * 获取权限状态报告
     */
    public String getPermissionStatusReport() {
        return String.format("权限控制状态: %s, 总请求数: %d, 通过率: %.2f%%",
                           enabled ? "已启用" : "已禁用",
                           stats.getTotalRequests(),
                           stats.getGrantRate());
    }
}