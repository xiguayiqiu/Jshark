package com.Jshark.util;

import com.Jshark.detectors.*;
import com.Jshark.DDoSAttackDetector;
import java.io.*;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 安全事件日志和报告系统
 */
public class SecurityLogger {
    
    private static SecurityLogger instance;
    private final String logDirectory;
    private final SimpleDateFormat dateFormat;
    private final SimpleDateFormat timestampFormat;
    private final Map<String, List<SecurityEvent>> eventStore;
    private final Map<String, AttackStatistics> attackStats;
    
    // 日志级别
    public enum LogLevel {
        DEBUG, INFO, WARN, ERROR, CRITICAL
    }
    
    // 事件类型
    public enum EventType {
        PORT_SCAN, DDoS_ATTACK, VULNERABILITY_EXPLOIT, MALICIOUS_TRAFFIC,
        BRUTE_FORCE, SQL_INJECTION, XSS_ATTACK, PATH_TRAVERSAL,
        COMMAND_INJECTION, BUFFER_OVERFLOW, BOTNET_C2, DATA_EXFILTRATION,
        CRYPTO_MINING, PROXY_TUNNEL, PHISHING, DNS_ATTACK, HTTP_ATTACK,
        TCP_ANOMALY, UDP_ANOMALY, BEHAVIORAL_ANOMALY, STATISTICAL_ANOMALY
    }
    
    private SecurityLogger(String logDirectory) {
        this.logDirectory = logDirectory;
        this.dateFormat = new SimpleDateFormat("yyyy-MM-dd");
        this.timestampFormat = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");
        this.eventStore = new ConcurrentHashMap<>();
        this.attackStats = new ConcurrentHashMap<>();
        
        // 创建日志目录
        File dir = new File(logDirectory);
        if (!dir.exists()) {
            dir.mkdirs();
        }
    }
    
    public static synchronized SecurityLogger getInstance(String logDirectory) {
        if (instance == null) {
            instance = new SecurityLogger(logDirectory);
        }
        return instance;
    }
    
    /**
     * 记录安全事件
     */
    public void logSecurityEvent(EventType eventType, LogLevel level, String sourceIP, 
                                String target, String description, String details) {
        SecurityEvent event = new SecurityEvent(eventType, level, sourceIP, target, 
                                              description, details, System.currentTimeMillis());
        
        // 存储事件
        String dateKey = dateFormat.format(new Date());
        eventStore.computeIfAbsent(dateKey, k -> Collections.synchronizedList(new ArrayList<>()))
                 .add(event);
        
        // 更新攻击统计
        updateAttackStatistics(event);
        
        // 写入日志文件
        writeToLogFile(event);
        
        // 控制台输出（仅显示WARN及以上级别）
        if (level.ordinal() >= LogLevel.WARN.ordinal()) {
            System.out.println(formatConsoleOutput(event));
        }
    }
    
    /**
     * 记录端口扫描警报
     */
    public void logPortScanAlert(PortScanDetector.PortScanAlert alert) {
        logSecurityEvent(
            EventType.PORT_SCAN,
            LogLevel.WARN,
            alert.getSourceIP(),
            alert.getTarget(),
            alert.getDescription(),
            String.format("扫描类型: %s, 扫描端口数: %d, 持续时间: %d秒", 
                        alert.getScanType(), alert.getPortCount(), alert.getDuration())
        );
    }
    
    /**
     * 记录DDoS攻击警报
     */
    public void logDDoSAlert(DDoSAttackDetector.DDoSAttack alert) {
        logSecurityEvent(
            EventType.DDoS_ATTACK,
            LogLevel.ERROR,
            alert.getSourceIP(),
            alert.getTargetIP(),
            alert.getDescription(),
            String.format("攻击类型: %s, 严重程度: %s", 
                        alert.getAttackType(), alert.getSeverity())
        );
    }
    
    /**
     * 记录漏洞攻击警报
     */
    public void logVulnerabilityAlert(VulnerabilityDetector.VulnerabilityAlert alert) {
        logSecurityEvent(
            getVulnerabilityEventType(alert.getAlertType()),
            LogLevel.ERROR,
            alert.getSourceIP(),
            alert.getTarget(),
            alert.getDescription(),
            String.format("受影响组件: %s, 可疑模式: %s", 
                        alert.getAffectedComponent(), alert.getSuspiciousPattern())
        );
    }
    
    /**
     * 记录恶意流量警报
     */
    public void logMaliciousTrafficAlert(MaliciousTrafficDetector.MaliciousTrafficAlert alert) {
        logSecurityEvent(
            getMaliciousTrafficEventType(alert.getAlertType()),
            getMaliciousTrafficLogLevel(alert.getSeverity()),
            alert.getSourceIP(),
            alert.getTarget(),
            alert.getDescription(),
            String.format("置信度: %.2f, 可疑模式: %s", 
                        alert.getConfidence(), alert.getSuspiciousPattern())
        );
    }
    
    /**
     * 生成安全报告
     */
    public SecurityReport generateSecurityReport(String startDate, String endDate) {
        List<SecurityEvent> eventsInRange = getEventsInRange(startDate, endDate);
        
        SecurityReport report = new SecurityReport();
        report.setReportId(UUID.randomUUID().toString());
        report.setStartDate(startDate);
        report.setEndDate(endDate);
        report.setGeneratedTime(System.currentTimeMillis());
        report.setTotalEvents(eventsInRange.size());
        
        // 统计事件类型分布
        Map<EventType, Integer> eventTypeStats = new HashMap<>();
        Map<LogLevel, Integer> severityStats = new HashMap<>();
        Map<String, Integer> sourceIPStats = new HashMap<>();
        
        for (SecurityEvent event : eventsInRange) {
            eventTypeStats.merge(event.getEventType(), 1, Integer::sum);
            severityStats.merge(event.getLevel(), 1, Integer::sum);
            sourceIPStats.merge(event.getSourceIP(), 1, Integer::sum);
        }
        
        report.setEventTypeStatistics(eventTypeStats);
        report.setSeverityStatistics(severityStats);
        report.setSourceIPStatistics(sourceIPStats);
        report.setEvents(eventsInRange);
        
        // 生成报告文件
        generateReportFile(report);
        
        return report;
    }
    
    /**
     * 生成实时安全摘要
     */
    public SecuritySummary generateRealTimeSummary() {
        SecuritySummary summary = new SecuritySummary();
        summary.setTimestamp(System.currentTimeMillis());
        
        // 获取最近1小时的事件
        Calendar calendar = Calendar.getInstance();
        calendar.add(Calendar.HOUR, -1);
        String startDate = dateFormat.format(calendar.getTime());
        String endDate = dateFormat.format(new Date());
        
        List<SecurityEvent> recentEvents = getEventsInRange(startDate, endDate);
        
        summary.setTotalEventsLastHour(recentEvents.size());
        summary.setCriticalEventsLastHour((int) recentEvents.stream()
            .filter(e -> e.getLevel() == LogLevel.CRITICAL)
            .count());
        summary.setErrorEventsLastHour((int) recentEvents.stream()
            .filter(e -> e.getLevel() == LogLevel.ERROR)
            .count());
        summary.setWarnEventsLastHour((int) recentEvents.stream()
            .filter(e -> e.getLevel() == LogLevel.WARN)
            .count());
        
        // 获取最活跃的攻击源
        Map<String, Integer> sourceCounts = new HashMap<>();
        for (SecurityEvent event : recentEvents) {
            sourceCounts.merge(event.getSourceIP(), 1, Integer::sum);
        }
        
        if (!sourceCounts.isEmpty()) {
            String topAttacker = sourceCounts.entrySet().stream()
                .max(Map.Entry.comparingByValue())
                .get().getKey();
            summary.setTopAttacker(topAttacker);
            summary.setTopAttackerEvents(sourceCounts.get(topAttacker));
        }
        
        return summary;
    }
    
    /**
     * 获取攻击统计信息
     */
    public Map<String, AttackStatistics> getAttackStatistics() {
        return new HashMap<>(attackStats);
    }
    
    /**
     * 清理旧日志文件
     */
    public void cleanupOldLogs(int daysToKeep) {
        Calendar calendar = Calendar.getInstance();
        calendar.add(Calendar.DAY_OF_MONTH, -daysToKeep);
        Date cutoffDate = calendar.getTime();
        
        File logDir = new File(logDirectory);
        File[] logFiles = logDir.listFiles((dir, name) -> name.endsWith(".log"));
        
        if (logFiles != null) {
            for (File file : logFiles) {
                try {
                    String fileName = file.getName().replace(".log", "");
                    Date fileDate = dateFormat.parse(fileName);
                    
                    if (fileDate.before(cutoffDate)) {
                        file.delete();
                        eventStore.remove(fileName);
                    }
                } catch (Exception e) {
                    // 忽略无法解析的文件名
                }
            }
        }
    }
    
    /**
     * 导出事件数据
     */
    public void exportEventsToCSV(String filename, String startDate, String endDate) {
        List<SecurityEvent> events = getEventsInRange(startDate, endDate);
        
        try (PrintWriter writer = new PrintWriter(new FileWriter(filename))) {
            // 写入CSV头部
            writer.println("Timestamp,EventType,Level,SourceIP,Target,Description,Details");
            
            // 写入事件数据
            for (SecurityEvent event : events) {
                writer.printf("%s,%s,%s,%s,%s,\"%s\",\"%s\"%n",
                    timestampFormat.format(new Date(event.getTimestamp())),
                    event.getEventType(),
                    event.getLevel(),
                    event.getSourceIP(),
                    event.getTarget(),
                    escapeCSV(event.getDescription()),
                    escapeCSV(event.getDetails())
                );
            }
        } catch (IOException e) {
            System.err.println("导出CSV失败: " + e.getMessage());
        }
    }
    
    private void updateAttackStatistics(SecurityEvent event) {
        AttackStatistics stats = attackStats.computeIfAbsent(event.getSourceIP(), 
            k -> new AttackStatistics(event.getSourceIP()));
        
        stats.totalEvents++;
        
        switch (event.getLevel()) {
            case CRITICAL: stats.criticalEvents++; break;
            case ERROR: stats.errorEvents++; break;
            case WARN: stats.warnEvents++; break;
            case INFO: stats.infoEvents++; break;
            case DEBUG: stats.debugEvents++; break;
        }
        
        stats.lastEventTime = event.getTimestamp();
        if (stats.firstEventTime == 0) {
            stats.firstEventTime = event.getTimestamp();
        }
    }
    
    private void writeToLogFile(SecurityEvent event) {
        String dateKey = dateFormat.format(new Date(event.getTimestamp()));
        String logFile = logDirectory + File.separator + dateKey + ".log";
        
        try (FileWriter writer = new FileWriter(logFile, true)) {
            writer.write(formatLogEntry(event) + "\n");
        } catch (IOException e) {
            System.err.println("写入日志文件失败: " + e.getMessage());
        }
    }
    
    private String formatLogEntry(SecurityEvent event) {
        return String.format("[%s] %s %s %s -> %s: %s | %s",
            timestampFormat.format(new Date(event.getTimestamp())),
            event.getLevel(),
            event.getEventType(),
            event.getSourceIP(),
            event.getTarget(),
            event.getDescription(),
            event.getDetails()
        );
    }
    
    private String formatConsoleOutput(SecurityEvent event) {
        String colorCode = getColorCode(event.getLevel());
        String resetCode = "\u001B[0m";
        
        return String.format("%s[%s] %s %s -> %s: %s%s",
            colorCode,
            timestampFormat.format(new Date(event.getTimestamp())),
            event.getLevel(),
            event.getSourceIP(),
            event.getTarget(),
            event.getDescription(),
            resetCode
        );
    }
    
    private String getColorCode(LogLevel level) {
        switch (level) {
            case CRITICAL: return "\u001B[31m"; // 红色
            case ERROR: return "\u001B[91m";    // 亮红色
            case WARN: return "\u001B[33m";    // 黄色
            case INFO: return "\u001B[32m";    // 绿色
            case DEBUG: return "\u001B[36m";   // 青色
            default: return "\u001B[0m";
        }
    }
    
    private List<SecurityEvent> getEventsInRange(String startDate, String endDate) {
        List<SecurityEvent> result = new ArrayList<>();
        
        try {
            Date start = dateFormat.parse(startDate);
            Date end = dateFormat.parse(endDate);
            
            for (Map.Entry<String, List<SecurityEvent>> entry : eventStore.entrySet()) {
                String dateKey = entry.getKey();
                Date eventDate = dateFormat.parse(dateKey);
                
                if (!eventDate.before(start) && !eventDate.after(end)) {
                    result.addAll(entry.getValue());
                }
            }
        } catch (Exception e) {
            System.err.println("解析日期范围失败: " + e.getMessage());
        }
        
        // 按时间排序
        result.sort(Comparator.comparing(SecurityEvent::getTimestamp));
        return result;
    }
    
    private void generateReportFile(SecurityReport report) {
        String reportFile = logDirectory + File.separator + "report_" + 
                          dateFormat.format(new Date(report.getGeneratedTime())) + ".txt";
        
        try (PrintWriter writer = new PrintWriter(new FileWriter(reportFile))) {
            writer.println("=== 安全事件报告 ===");
            writer.println("报告ID: " + report.getReportId());
            writer.println("时间范围: " + report.getStartDate() + " 至 " + report.getEndDate());
            writer.println("生成时间: " + timestampFormat.format(new Date(report.getGeneratedTime())));
            writer.println("总事件数: " + report.getTotalEvents());
            writer.println();
            
            writer.println("=== 事件类型统计 ===");
            for (Map.Entry<EventType, Integer> entry : report.getEventTypeStatistics().entrySet()) {
                writer.printf("%-25s: %d\n", entry.getKey(), entry.getValue());
            }
            writer.println();
            
            writer.println("=== 严重程度统计 ===");
            for (Map.Entry<LogLevel, Integer> entry : report.getSeverityStatistics().entrySet()) {
                writer.printf("%-10s: %d\n", entry.getKey(), entry.getValue());
            }
            writer.println();
            
            writer.println("=== 详细事件列表 ===");
            for (SecurityEvent event : report.getEvents()) {
                writer.println(formatLogEntry(event));
            }
        } catch (IOException e) {
            System.err.println("生成报告文件失败: " + e.getMessage());
        }
    }
    
    private EventType getVulnerabilityEventType(String alertType) {
        switch (alertType) {
            case "SQL注入攻击": return EventType.SQL_INJECTION;
            case "跨站脚本攻击(XSS)": return EventType.XSS_ATTACK;
            case "路径遍历攻击": return EventType.PATH_TRAVERSAL;
            case "命令注入攻击": return EventType.COMMAND_INJECTION;
            case "缓冲区溢出攻击": return EventType.BUFFER_OVERFLOW;
            default: return EventType.VULNERABILITY_EXPLOIT;
        }
    }
    
    private EventType getMaliciousTrafficEventType(String alertType) {
        switch (alertType) {
            case "僵尸网络C&C通信": return EventType.BOTNET_C2;
            case "恶意软件通信": return EventType.MALICIOUS_TRAFFIC;
            case "数据泄露尝试": return EventType.DATA_EXFILTRATION;
            case "加密挖矿流量": return EventType.CRYPTO_MINING;
            case "代理隧道流量": return EventType.PROXY_TUNNEL;
            case "网络钓鱼流量": return EventType.PHISHING;
            default: return EventType.MALICIOUS_TRAFFIC;
        }
    }
    
    private LogLevel getMaliciousTrafficLogLevel(String severity) {
        switch (severity) {
            case "高": return LogLevel.ERROR;
            case "中": return LogLevel.WARN;
            case "低": return LogLevel.INFO;
            default: return LogLevel.INFO;
        }
    }
    
    private String escapeCSV(String text) {
        if (text == null) return "";
        return text.replace("\"", "\"\"");
    }
    
    /**
     * 安全事件类
     */
    public static class SecurityEvent {
        private EventType eventType;
        private LogLevel level;
        private String sourceIP;
        private String target;
        private String description;
        private String details;
        private long timestamp;
        
        public SecurityEvent(EventType eventType, LogLevel level, String sourceIP, 
                           String target, String description, String details, long timestamp) {
            this.eventType = eventType;
            this.level = level;
            this.sourceIP = sourceIP;
            this.target = target;
            this.description = description;
            this.details = details;
            this.timestamp = timestamp;
        }
        
        // Getters
        public EventType getEventType() { return eventType; }
        public LogLevel getLevel() { return level; }
        public String getSourceIP() { return sourceIP; }
        public String getTarget() { return target; }
        public String getDescription() { return description; }
        public String getDetails() { return details; }
        public long getTimestamp() { return timestamp; }
    }
    
    /**
     * 安全报告类
     */
    public static class SecurityReport {
        private String reportId;
        private String startDate;
        private String endDate;
        private long generatedTime;
        private int totalEvents;
        private Map<EventType, Integer> eventTypeStatistics;
        private Map<LogLevel, Integer> severityStatistics;
        private Map<String, Integer> sourceIPStatistics;
        private List<SecurityEvent> events;
        
        // Getters and Setters
        public String getReportId() { return reportId; }
        public void setReportId(String reportId) { this.reportId = reportId; }
        public String getStartDate() { return startDate; }
        public void setStartDate(String startDate) { this.startDate = startDate; }
        public String getEndDate() { return endDate; }
        public void setEndDate(String endDate) { this.endDate = endDate; }
        public long getGeneratedTime() { return generatedTime; }
        public void setGeneratedTime(long generatedTime) { this.generatedTime = generatedTime; }
        public int getTotalEvents() { return totalEvents; }
        public void setTotalEvents(int totalEvents) { this.totalEvents = totalEvents; }
        public Map<EventType, Integer> getEventTypeStatistics() { return eventTypeStatistics; }
        public void setEventTypeStatistics(Map<EventType, Integer> eventTypeStatistics) { this.eventTypeStatistics = eventTypeStatistics; }
        public Map<LogLevel, Integer> getSeverityStatistics() { return severityStatistics; }
        public void setSeverityStatistics(Map<LogLevel, Integer> severityStatistics) { this.severityStatistics = severityStatistics; }
        public Map<String, Integer> getSourceIPStatistics() { return sourceIPStatistics; }
        public void setSourceIPStatistics(Map<String, Integer> sourceIPStatistics) { this.sourceIPStatistics = sourceIPStatistics; }
        public List<SecurityEvent> getEvents() { return events; }
        public void setEvents(List<SecurityEvent> events) { this.events = events; }
    }
    
    /**
     * 安全摘要类
     */
    public static class SecuritySummary {
        private long timestamp;
        private int totalEventsLastHour;
        private int criticalEventsLastHour;
        private int errorEventsLastHour;
        private int warnEventsLastHour;
        private String topAttacker;
        private int topAttackerEvents;
        
        // Getters and Setters
        public long getTimestamp() { return timestamp; }
        public void setTimestamp(long timestamp) { this.timestamp = timestamp; }
        public int getTotalEventsLastHour() { return totalEventsLastHour; }
        public void setTotalEventsLastHour(int totalEventsLastHour) { this.totalEventsLastHour = totalEventsLastHour; }
        public int getCriticalEventsLastHour() { return criticalEventsLastHour; }
        public void setCriticalEventsLastHour(int criticalEventsLastHour) { this.criticalEventsLastHour = criticalEventsLastHour; }
        public int getErrorEventsLastHour() { return errorEventsLastHour; }
        public void setErrorEventsLastHour(int errorEventsLastHour) { this.errorEventsLastHour = errorEventsLastHour; }
        public int getWarnEventsLastHour() { return warnEventsLastHour; }
        public void setWarnEventsLastHour(int warnEventsLastHour) { this.warnEventsLastHour = warnEventsLastHour; }
        public String getTopAttacker() { return topAttacker; }
        public void setTopAttacker(String topAttacker) { this.topAttacker = topAttacker; }
        public int getTopAttackerEvents() { return topAttackerEvents; }
        public void setTopAttackerEvents(int topAttackerEvents) { this.topAttackerEvents = topAttackerEvents; }
    }
    
    /**
     * 攻击统计类
     */
    public static class AttackStatistics {
        private String sourceIP;
        private int totalEvents;
        private int criticalEvents;
        private int errorEvents;
        private int warnEvents;
        private int infoEvents;
        private int debugEvents;
        private long firstEventTime;
        private long lastEventTime;
        
        public AttackStatistics(String sourceIP) {
            this.sourceIP = sourceIP;
        }
        
        // Getters
        public String getSourceIP() { return sourceIP; }
        public int getTotalEvents() { return totalEvents; }
        public int getCriticalEvents() { return criticalEvents; }
        public int getErrorEvents() { return errorEvents; }
        public int getWarnEvents() { return warnEvents; }
        public int getInfoEvents() { return infoEvents; }
        public int getDebugEvents() { return debugEvents; }
        public long getFirstEventTime() { return firstEventTime; }
        public long getLastEventTime() { return lastEventTime; }
    }
}