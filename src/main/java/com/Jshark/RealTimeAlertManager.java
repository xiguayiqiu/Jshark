package com.Jshark;

import javax.swing.*;
import java.awt.*;
import java.util.*;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Logger;

/**
 * 实时威胁告警管理器
 * <p>负责处理威胁检测结果，提供实时告警通知、告警聚合、告警抑制等功能。</p>
 * @author Jshark Team
 * @version 1.0
 */
public class RealTimeAlertManager {
    
    private static final Logger logger = Logger.getLogger(RealTimeAlertManager.class.getName());
    
    // 告警存储
    private final List<SecurityAlert> activeAlerts;
    private final Map<String, AlertStatistics> alertStatistics;
    private final Map<String, Long> suppressedAlerts;
    
    // 批量告警处理
    private final List<SecurityAlert> pendingAlerts;
    private java.util.Timer batchAlertTimer;
    private final int batchAlertWindowMs = 5000; // 5秒批量处理窗口
    private final int maxBatchAlerts = 10; // 最大批量告警数量
    
    // 配置参数
    private int maxAlertsPerHour = 100;
    private int alertSuppressionWindowMs = 60000; // 1分钟
    private int maxActiveAlerts = 1000;
    private boolean enableSoundAlert = true;
    private boolean enableVisualAlert = true;
    private boolean enablePopupAlert = true;
    private boolean enableBatchProcessing = true; // 启用批量处理
    
    // 监听器
    private final List<AlertListener> listeners;
    
    // 告警级别定义
    public static final String SEVERITY_CRITICAL = "CRITICAL";
    public static final String SEVERITY_HIGH = "HIGH";
    public static final String SEVERITY_MEDIUM = "MEDIUM";
    public static final String SEVERITY_LOW = "LOW";
    public static final String SEVERITY_INFO = "INFO";
    
    /**
     * 构造函数
     */
    public RealTimeAlertManager() {
        this.activeAlerts = new CopyOnWriteArrayList<>();
        this.alertStatistics = new ConcurrentHashMap<>();
        this.suppressedAlerts = new ConcurrentHashMap<>();
        this.pendingAlerts = new CopyOnWriteArrayList<>();
        this.listeners = new CopyOnWriteArrayList<>();
        
        // 初始化批量告警定时器
        initializeBatchAlertTimer();
        
        // 启动告警清理线程
        startAlertCleanupThread();
    }
    
    /**
     * 处理检测到的威胁
     */
    public void processDetectedThreats(List<NetworkThreatPredictor.DetectedThreat> threats) {
        if (threats == null || threats.isEmpty()) {
            return;
        }
        
        for (NetworkThreatPredictor.DetectedThreat threat : threats) {
            processSingleThreat(threat);
        }
    }
    
    /**
     * 处理单个威胁
     */
    private void processSingleThreat(NetworkThreatPredictor.DetectedThreat threat) {
        // 检查是否应该抑制此告警
        if (shouldSuppressAlert(threat)) {
            return;
        }
        
        // 检查告警频率限制
        if (exceedsRateLimit(threat)) {
            return;
        }
        
        // 创建安全告警
        SecurityAlert alert = createSecurityAlert(threat);
        
        if (enableBatchProcessing) {
            // 使用批量处理模式
            addAlertToBatch(alert);
        } else {
            // 使用立即处理模式
            processSingleAlert(alert);
        }
        
        logger.info("处理安全告警: " + alert.getDescription());
    }
    
    /**
     * 添加告警到批量处理队列
     */
    private synchronized void addAlertToBatch(SecurityAlert alert) {
        pendingAlerts.add(alert);
        
        // 如果达到最大批量数量，立即处理
        if (pendingAlerts.size() >= maxBatchAlerts) {
            processBatchAlerts();
        }
    }
    
    /**
     * 处理单个告警
     */
    private void processSingleAlert(SecurityAlert alert) {
        // 添加到活跃告警列表
        addActiveAlert(alert);
        
        // 更新统计信息
        updateStatistics(alert);
        
        // 通知监听器
        notifyListeners(alert);
        
        // 触发告警通知
        triggerAlertNotification(alert);
    }
    
    /**
     * 检查是否应该抑制告警
     */
    private boolean shouldSuppressAlert(NetworkThreatPredictor.DetectedThreat threat) {
        String alertKey = generateAlertKey(threat);
        Long lastAlertTime = suppressedAlerts.get(alertKey);
        
        if (lastAlertTime != null) {
            long timeSinceLastAlert = System.currentTimeMillis() - lastAlertTime;
            if (timeSinceLastAlert < alertSuppressionWindowMs) {
                // 在抑制窗口内，抑制此告警
                return true;
            }
        }
        
        // 更新抑制时间
        suppressedAlerts.put(alertKey, System.currentTimeMillis());
        return false;
    }
    
    /**
     * 检查是否超过频率限制
     */
    private boolean exceedsRateLimit(NetworkThreatPredictor.DetectedThreat threat) {
        String alertType = threat.getThreatType();
        AlertStatistics stats = alertStatistics.get(alertType);
        
        if (stats != null) {
            long currentHour = System.currentTimeMillis() / (60 * 60 * 1000);
            if (stats.getLastHour() == currentHour && 
                stats.getCountThisHour() >= maxAlertsPerHour) {
                // 超过每小时告警限制
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * 创建安全告警
     */
    private SecurityAlert createSecurityAlert(NetworkThreatPredictor.DetectedThreat threat) {
        String severity = mapThreatSeverity(threat.getSeverity());
        
        return new SecurityAlert(
            threat.getThreatType(),
            threat.getSourceIP(),
            threat.getTargetIP(),
            threat.getDescription(),
            severity,
            threat.getTimestamp(),
            generateAlertId(),
            calculateConfidence(threat)
        );
    }
    
    /**
     * 映射威胁严重性到告警级别
     */
    private String mapThreatSeverity(String threatSeverity) {
        switch (threatSeverity.toLowerCase()) {
            case "高": return SEVERITY_HIGH;
            case "中": return SEVERITY_MEDIUM;
            case "低": return SEVERITY_LOW;
            default: return SEVERITY_MEDIUM;
        }
    }
    
    /**
     * 生成告警唯一标识
     */
    private String generateAlertId() {
        return "ALERT_" + System.currentTimeMillis() + "_" + UUID.randomUUID().toString().substring(0, 8);
    }
    
    /**
     * 计算告警置信度
     */
    private double calculateConfidence(NetworkThreatPredictor.DetectedThreat threat) {
        // 基于威胁类型和严重性计算置信度
        String severity = threat.getSeverity();
        switch (severity.toLowerCase()) {
            case "高": return 0.9;
            case "中": return 0.7;
            case "低": return 0.5;
            default: return 0.6;
        }
    }
    
    /**
     * 生成告警抑制键
     */
    private String generateAlertKey(NetworkThreatPredictor.DetectedThreat threat) {
        return threat.getThreatType() + "_" + threat.getSourceIP() + "_" + threat.getTargetIP();
    }
    
    /**
     * 添加活跃告警
     */
    private void addActiveAlert(SecurityAlert alert) {
        // 检查活跃告警数量限制
        if (activeAlerts.size() >= maxActiveAlerts) {
            // 移除最旧的告警
            activeAlerts.remove(0);
        }
        
        activeAlerts.add(alert);
    }
    
    /**
     * 更新统计信息
     */
    private void updateStatistics(SecurityAlert alert) {
        String alertType = alert.getAlertType();
        AlertStatistics stats = alertStatistics.computeIfAbsent(alertType, 
            k -> new AlertStatistics(alertType));
        
        stats.incrementCount();
    }
    
    /**
     * 通知监听器
     */
    private void notifyListeners(SecurityAlert alert) {
        for (AlertListener listener : listeners) {
            try {
                listener.onAlertReceived(alert);
            } catch (Exception e) {
                logger.warning("告警监听器通知失败: " + e.getMessage());
            }
        }
    }
    
    /**
     * 触发告警通知
     */
    private void triggerAlertNotification(SecurityAlert alert) {
        if (enableVisualAlert) {
            showVisualAlert(alert);
        }
        
        if (enablePopupAlert && isHighSeverity(alert)) {
            showPopupAlert(alert);
        }
        
        if (enableSoundAlert && isHighSeverity(alert)) {
            playAlertSound();
        }
    }
    
    /**
     * 显示视觉告警
     */
    private void showVisualAlert(SecurityAlert alert) {
        // 在UI组件中显示视觉告警
        // 具体实现在UI组件中处理
    }
    
    /**
     * 显示弹出告警
     */
    private void showPopupAlert(SecurityAlert alert) {
        // 检查是否已经有弹窗显示，避免同时弹出多个窗口
        if (isPopupAlreadyShowing()) {
            logger.fine("已有弹窗显示，跳过新弹窗: " + alert.getAlertType());
            return;
        }
        
        // 在事件分发线程中显示弹出窗口
        SwingUtilities.invokeLater(() -> {
            try {
                // 使用自定义的弹窗管理器，避免阻塞UI
                showSmartPopupAlert(alert);
            } catch (Exception e) {
                logger.warning("弹窗显示失败: " + e.getMessage());
            }
        });
    }
    
    /**
     * 检查是否已经有弹窗显示
     */
    private boolean isPopupAlreadyShowing() {
        // 检查是否有模态对话框正在显示
        Window[] windows = Window.getWindows();
        for (Window window : windows) {
            if (window.isShowing() && window instanceof JDialog) {
                JDialog dialog = (JDialog) window;
                if (dialog.isModal() && dialog.getTitle() != null && 
                    dialog.getTitle().contains("安全告警")) {
                    return true;
                }
            }
        }
        return false;
    }
    
    /**
     * 智能弹窗显示
     */
    private void showSmartPopupAlert(SecurityAlert alert) {
        // 创建非模态对话框，避免阻塞UI
        JDialog dialog = new JDialog((Frame) null, "安全告警 - " + alert.getSeverity(), false);
        dialog.setDefaultCloseOperation(JDialog.DISPOSE_ON_CLOSE);
        
        // 设置弹窗内容
        JPanel panel = new JPanel(new BorderLayout(10, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(15, 15, 15, 15));
        
        // 告警图标
        JLabel iconLabel = new JLabel();
        if (SEVERITY_CRITICAL.equals(alert.getSeverity())) {
            iconLabel.setIcon(UIManager.getIcon("OptionPane.errorIcon"));
        } else if (SEVERITY_HIGH.equals(alert.getSeverity())) {
            iconLabel.setIcon(UIManager.getIcon("OptionPane.warningIcon"));
        } else {
            iconLabel.setIcon(UIManager.getIcon("OptionPane.informationIcon"));
        }
        
        // 告警消息
        JTextArea messageArea = new JTextArea(createAlertMessage(alert));
        messageArea.setEditable(false);
        messageArea.setBackground(panel.getBackground());
        messageArea.setLineWrap(true);
        messageArea.setWrapStyleWord(true);
        messageArea.setFont(new Font("微软雅黑", Font.PLAIN, 12));
        
        // 按钮面板
        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT));
        JButton okButton = new JButton("确定");
        JButton muteButton = new JButton("静音5分钟");
        
        okButton.addActionListener(e -> dialog.dispose());
        muteButton.addActionListener(e -> {
            // 静音功能：暂时禁用弹窗
            enablePopupAlert = false;
            java.util.Timer muteTimer = new java.util.Timer("MuteTimer", true);
            muteTimer.schedule(new TimerTask() {
                @Override
                public void run() {
                    enablePopupAlert = true;
                    logger.info("弹窗静音已解除");
                }
            }, 5 * 60 * 1000); // 5分钟
            dialog.dispose();
        });
        
        buttonPanel.add(muteButton);
        buttonPanel.add(okButton);
        
        // 布局组件
        JPanel contentPanel = new JPanel(new BorderLayout(10, 10));
        contentPanel.add(iconLabel, BorderLayout.WEST);
        contentPanel.add(new JScrollPane(messageArea), BorderLayout.CENTER);
        
        panel.add(contentPanel, BorderLayout.CENTER);
        panel.add(buttonPanel, BorderLayout.SOUTH);
        
        dialog.setContentPane(panel);
        dialog.pack();
        
        // 设置弹窗位置（屏幕右上角）
        Dimension screenSize = Toolkit.getDefaultToolkit().getScreenSize();
        int x = screenSize.width - dialog.getWidth() - 20;
        int y = 20;
        dialog.setLocation(x, y);
        
        // 自动关闭定时器（30秒后自动关闭）
        java.util.Timer autoCloseTimer = new java.util.Timer("AutoCloseTimer", true);
        autoCloseTimer.schedule(new TimerTask() {
            @Override
            public void run() {
                SwingUtilities.invokeLater(() -> {
                    if (dialog.isVisible()) {
                        dialog.dispose();
                        logger.fine("弹窗自动关闭");
                    }
                });
            }
        }, 30000);
        
        dialog.setVisible(true);
    }
    
    /**
     * 创建告警消息
     */
    private String createAlertMessage(SecurityAlert alert) {
        return String.format(
            "检测到安全威胁！\n" +
            "类型: %s\n" +
            "源IP: %s\n" +
            "目标IP: %s\n" +
            "严重性: %s\n" +
            "时间: %s\n" +
            "描述: %s",
            alert.getAlertType(),
            alert.getSourceIP(),
            alert.getTargetIP(),
            alert.getSeverity(),
            new Date(alert.getTimestamp()),
            alert.getDescription()
        );
    }
    
    /**
     * 播放告警声音
     */
    private void playAlertSound() {
        // 播放系统默认警告声音
        Toolkit.getDefaultToolkit().beep();
    }
    
    /**
     * 检查是否为高严重性告警
     */
    private boolean isHighSeverity(SecurityAlert alert) {
        return SEVERITY_HIGH.equals(alert.getSeverity()) || 
               SEVERITY_CRITICAL.equals(alert.getSeverity());
    }
    
    /**
     * 启动告警清理线程
     */
    private void startAlertCleanupThread() {
        Thread cleanupThread = new Thread(() -> {
            while (true) {
                try {
                    Thread.sleep(30000); // 每30秒清理一次
                    cleanupOldAlerts();
                    cleanupOldStatistics();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        });
        
        cleanupThread.setDaemon(true);
        cleanupThread.setName("AlertCleanupThread");
        cleanupThread.start();
    }
    
    /**
     * 清理旧告警
     */
    private void cleanupOldAlerts() {
        long currentTime = System.currentTimeMillis();
        long maxAge = 24 * 60 * 60 * 1000; // 24小时
        
        activeAlerts.removeIf(alert -> 
            (currentTime - alert.getTimestamp()) > maxAge
        );
        
        // 清理过期的抑制记录
        suppressedAlerts.entrySet().removeIf(entry -> 
            (currentTime - entry.getValue()) > alertSuppressionWindowMs * 2
        );
    }
    
    /**
     * 清理旧统计信息
     */
    private void cleanupOldStatistics() {
        long currentHour = System.currentTimeMillis() / (60 * 60 * 1000);
        
        for (AlertStatistics stats : alertStatistics.values()) {
            if (stats.getLastHour() < currentHour - 24) {
                // 清理24小时前的统计信息
                stats.resetHourlyCount();
            }
        }
    }
    
    /**
     * 获取活跃告警列表
     */
    public List<SecurityAlert> getActiveAlerts() {
        return new ArrayList<>(activeAlerts);
    }
    
    /**
     * 按严重性获取活跃告警
     */
    public List<SecurityAlert> getActiveAlertsBySeverity(String severity) {
        List<SecurityAlert> result = new ArrayList<>();
        for (SecurityAlert alert : activeAlerts) {
            if (severity.equals(alert.getSeverity())) {
                result.add(alert);
            }
        }
        return result;
    }
    
    /**
     * 获取告警统计信息
     */
    public Map<String, AlertStatistics> getAlertStatistics() {
        return new HashMap<>(alertStatistics);
    }
    
    /**
     * 获取综合统计信息
     */
    public AlertStatistics getStatistics() {
        AlertStatistics stats = new AlertStatistics("综合统计");
        
        // 计算各种威胁类型的总数
        long portScanCount = alertStatistics.getOrDefault("端口扫描攻击", new AlertStatistics("端口扫描攻击")).getTotalCount();
        long bruteForceCount = alertStatistics.getOrDefault("暴力破解攻击", new AlertStatistics("暴力破解攻击")).getTotalCount();
        long ddosCount = alertStatistics.getOrDefault("DDoS攻击", new AlertStatistics("DDoS攻击")).getTotalCount();
        long injectionCount = alertStatistics.getOrDefault("SQL注入攻击", new AlertStatistics("SQL注入攻击")).getTotalCount() +
                           alertStatistics.getOrDefault("XSS攻击", new AlertStatistics("XSS攻击")).getTotalCount() +
                           alertStatistics.getOrDefault("命令注入攻击", new AlertStatistics("命令注入攻击")).getTotalCount();
        long dataTheftCount = alertStatistics.getOrDefault("可疑数据传输", new AlertStatistics("可疑数据传输")).getTotalCount();
        
        // 计算严重性统计
        long highSeverityCount = 0;
        long mediumSeverityCount = 0;
        long lowSeverityCount = 0;
        
        for (SecurityAlert alert : activeAlerts) {
            switch (alert.getSeverity()) {
                case SEVERITY_HIGH:
                    highSeverityCount++;
                    break;
                case SEVERITY_MEDIUM:
                    mediumSeverityCount++;
                    break;
                case SEVERITY_LOW:
                    lowSeverityCount++;
                    break;
            }
        }
        
        // 设置综合统计信息
        stats.totalCount = portScanCount + bruteForceCount + ddosCount + injectionCount + dataTheftCount;
        stats.highSeverityCount = highSeverityCount;
        stats.mediumSeverityCount = mediumSeverityCount;
        stats.lowSeverityCount = lowSeverityCount;
        stats.portScanCount = portScanCount;
        stats.bruteForceCount = bruteForceCount;
        stats.ddosCount = ddosCount;
        stats.injectionCount = injectionCount;
        stats.dataTheftCount = dataTheftCount;
        
        return stats;
    }
    
    /**
     * 初始化批量告警定时器
     */
    private void initializeBatchAlertTimer() {
        batchAlertTimer = new java.util.Timer("BatchAlertTimer", true);
        batchAlertTimer.scheduleAtFixedRate(new TimerTask() {
            @Override
            public void run() {
                processBatchAlerts();
            }
        }, batchAlertWindowMs, batchAlertWindowMs);
    }
    
    /**
     * 处理批量告警
     */
    private synchronized void processBatchAlerts() {
        if (pendingAlerts.isEmpty()) {
            return;
        }
        
        // 合并相似告警
        List<SecurityAlert> mergedAlerts = mergeSimilarAlerts(pendingAlerts);
        
        // 清空待处理告警
        pendingAlerts.clear();
        
        // 处理合并后的告警
        for (SecurityAlert alert : mergedAlerts) {
            processSingleAlert(alert);
        }
    }
    
    /**
     * 合并相似告警
     */
    private List<SecurityAlert> mergeSimilarAlerts(List<SecurityAlert> alerts) {
        Map<String, SecurityAlert> mergedAlerts = new HashMap<>();
        
        for (SecurityAlert alert : alerts) {
            String alertKey = generateAlertKey(alert);
            
            if (mergedAlerts.containsKey(alertKey)) {
                // 合并相似告警
                SecurityAlert existingAlert = mergedAlerts.get(alertKey);
                mergedAlerts.put(alertKey, mergeAlerts(existingAlert, alert));
            } else {
                mergedAlerts.put(alertKey, alert);
            }
        }
        
        return new ArrayList<>(mergedAlerts.values());
    }
    
    /**
     * 生成告警合并键
     */
    private String generateAlertKey(SecurityAlert alert) {
        return String.format("%s-%s-%s", 
            alert.getAlertType(), 
            alert.getSourceIP(), 
            alert.getSeverity());
    }
    
    /**
     * 合并两个告警
     */
    private SecurityAlert mergeAlerts(SecurityAlert alert1, SecurityAlert alert2) {
        // 使用时间更早的告警作为基础
        SecurityAlert baseAlert = alert1.getTimestamp() < alert2.getTimestamp() ? alert1 : alert2;
        
        // 创建合并后的描述
        String mergedDescription = String.format(
            "检测到多个%s威胁（共%d次）从%s发起攻击",
            baseAlert.getAlertType(),
            2, // 这里可以扩展为实际计数
            baseAlert.getSourceIP()
        );
        
        // 返回合并后的告警（这里简化处理，实际应该创建新的告警对象）
        return baseAlert;
    }
    
    /**
     * 添加告警监听器
     */
    public void addAlertListener(AlertListener listener) {
        listeners.add(listener);
    }
    
    /**
     * 移除告警监听器
     */
    public void removeAlertListener(AlertListener listener) {
        listeners.remove(listener);
    }
    
    /**
     * 清除所有告警
     */
    public void clearAllAlerts() {
        activeAlerts.clear();
        suppressedAlerts.clear();
        
        for (AlertListener listener : listeners) {
            try {
                listener.onAlertsCleared();
            } catch (Exception e) {
                logger.warning("告警清理监听器通知失败: " + e.getMessage());
            }
        }
    }
    
    /**
     * 设置配置参数
     */
    public void setConfiguration(int maxAlertsPerHour, int alertSuppressionWindowMs, 
                                int maxActiveAlerts, boolean enableSoundAlert, 
                                boolean enableVisualAlert, boolean enablePopupAlert) {
        this.maxAlertsPerHour = maxAlertsPerHour;
        this.alertSuppressionWindowMs = alertSuppressionWindowMs;
        this.maxActiveAlerts = maxActiveAlerts;
        this.enableSoundAlert = enableSoundAlert;
        this.enableVisualAlert = enableVisualAlert;
        this.enablePopupAlert = enablePopupAlert;
    }
    
    /**
     * 关闭告警管理器
     */
    public void shutdown() {
        clearAllAlerts();
        alertStatistics.clear();
        listeners.clear();
        logger.info("实时告警管理器已关闭");
    }
    
    /**
     * 安全告警类
     */
    public static class SecurityAlert {
        private final String alertId;
        private final String alertType;
        private final String sourceIP;
        private final String targetIP;
        private final String description;
        private final String severity;
        private final long timestamp;
        private final double confidence;
        
        public SecurityAlert(String alertType, String sourceIP, String targetIP, 
                           String description, String severity, long timestamp, 
                           String alertId, double confidence) {
            this.alertType = alertType;
            this.sourceIP = sourceIP;
            this.targetIP = targetIP;
            this.description = description;
            this.severity = severity;
            this.timestamp = timestamp;
            this.alertId = alertId;
            this.confidence = confidence;
        }
        
        // Getters
        public String getAlertId() { return alertId; }
        public String getAlertType() { return alertType; }
        public String getSourceIP() { return sourceIP; }
        public String getTargetIP() { return targetIP; }
        public String getDescription() { return description; }
        public String getSeverity() { return severity; }
        public long getTimestamp() { return timestamp; }
        public double getConfidence() { return confidence; }
        
        @Override
        public String toString() {
            return String.format("[%s] %s: %s -> %s - %s (置信度: %.2f)", 
                severity, alertType, sourceIP, targetIP, description, confidence);
        }
    }
    
    /**
     * 告警统计类
     */
    public static class AlertStatistics {
        private final String alertType;
        private long totalCount;
        private long countThisHour;
        private long lastHour;
        
        // 综合统计字段
        private long highSeverityCount;
        private long mediumSeverityCount;
        private long lowSeverityCount;
        private long portScanCount;
        private long bruteForceCount;
        private long ddosCount;
        private long injectionCount;
        private long dataTheftCount;
        
        public AlertStatistics(String alertType) {
            this.alertType = alertType;
            this.totalCount = 0;
            this.countThisHour = 0;
            this.lastHour = System.currentTimeMillis() / (60 * 60 * 1000);
            this.highSeverityCount = 0;
            this.mediumSeverityCount = 0;
            this.lowSeverityCount = 0;
            this.portScanCount = 0;
            this.bruteForceCount = 0;
            this.ddosCount = 0;
            this.injectionCount = 0;
            this.dataTheftCount = 0;
        }
        
        public void incrementCount() {
            totalCount++;
            
            long currentHour = System.currentTimeMillis() / (60 * 60 * 1000);
            if (currentHour == lastHour) {
                countThisHour++;
            } else {
                // 新的一小时，重置计数
                countThisHour = 1;
                lastHour = currentHour;
            }
        }
        
        public void resetHourlyCount() {
            countThisHour = 0;
            lastHour = System.currentTimeMillis() / (60 * 60 * 1000);
        }
        
        // Getters
        public String getAlertType() { return alertType; }
        public long getTotalCount() { return totalCount; }
        public long getCountThisHour() { return countThisHour; }
        public long getLastHour() { return lastHour; }
        public long getHighSeverityCount() { return highSeverityCount; }
        public long getMediumSeverityCount() { return mediumSeverityCount; }
        public long getLowSeverityCount() { return lowSeverityCount; }
        public long getPortScanCount() { return portScanCount; }
        public long getBruteForceCount() { return bruteForceCount; }
        public long getDdosCount() { return ddosCount; }
        public long getInjectionCount() { return injectionCount; }
        public long getDataTheftCount() { return dataTheftCount; }
    }
    
    /**
     * 告警监听器接口
     */
    public interface AlertListener {
        void onAlertReceived(SecurityAlert alert);
        void onAlertsCleared();
    }
}