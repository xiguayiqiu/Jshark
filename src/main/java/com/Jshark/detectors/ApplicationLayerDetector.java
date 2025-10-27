package com.Jshark.detectors;

import com.Jshark.*;
import java.util.*;

/**
 * 应用层攻击检测器
 */
public class ApplicationLayerDetector implements DDoSAttackDetector.AttackPatternDetector {
    
    private DDoSConfig config;
    
    public ApplicationLayerDetector(DDoSConfig config) {
        this.config = config;
    }
    
    @Override
    public List<DDoSAttackDetector.DDoSAttack> detect(Map<String, List<PacketInfo>> timeWindowPackets) {
        List<DDoSAttackDetector.DDoSAttack> attacks = new ArrayList<>();
        
        if (!config.isEnableApplicationLayerDetection()) {
            return attacks;
        }
        
        // 统计应用层攻击特征
        Map<String, ApplicationLayerMetrics> targetMetrics = calculateApplicationLayerMetrics(timeWindowPackets);
        
        for (Map.Entry<String, ApplicationLayerMetrics> entry : targetMetrics.entrySet()) {
            String targetIP = entry.getKey();
            ApplicationLayerMetrics metrics = entry.getValue();
            
            List<String> detectedAttacks = detectApplicationLayerAttacks(metrics);
            
            for (String attackType : detectedAttacks) {
                DDoSAttackDetector.DDoSAttack attack = new DDoSAttackDetector.DDoSAttack(
                    attackType,
                    "多个源IP",
                    targetIP,
                    "高",
                    String.format("检测到针对 %s 的应用层攻击：%s", targetIP, getAttackDescription(attackType, metrics))
                );
                
                // 添加详细指标
                attack.addMetric("httpRequestCount", metrics.httpRequestCount);
                attack.addMetric("sourceCount", metrics.sourceCount);
                attack.addMetric("sqlInjectionAttempts", metrics.sqlInjectionAttempts);
                attack.addMetric("xssAttempts", metrics.xssAttempts);
                attack.addMetric("pathTraversalAttempts", metrics.pathTraversalAttempts);
                attack.addMetric("suspiciousUserAgents", metrics.suspiciousUserAgents);
                attack.addMetric("suspiciousReferers", metrics.suspiciousReferers);
                
                attacks.add(attack);
            }
        }
        
        return attacks;
    }
    
    /**
     * 计算应用层攻击指标
     */
    private Map<String, ApplicationLayerMetrics> calculateApplicationLayerMetrics(Map<String, List<PacketInfo>> timeWindowPackets) {
        Map<String, ApplicationLayerMetrics> metricsMap = new HashMap<>();
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                if (packet.getProtocol().contains("HTTP")) {
                    String targetIP = packet.getDestination();
                    String info = packet.getInfo();
                    
                    if (info != null && !info.isEmpty()) {
                        ApplicationLayerMetrics metrics = metricsMap.computeIfAbsent(targetIP, k -> new ApplicationLayerMetrics());
                        
                        metrics.httpRequestCount++;
                        metrics.sourceIPs.add(packet.getSource());
                        
                        // 检测SQL注入尝试
                        if (containsSQLInjectionPattern(info)) {
                            metrics.sqlInjectionAttempts++;
                        }
                        
                        // 检测XSS尝试
                        if (containsXSSPattern(info)) {
                            metrics.xssAttempts++;
                        }
                        
                        // 检测路径遍历尝试
                        if (containsPathTraversalPattern(info)) {
                            metrics.pathTraversalAttempts++;
                        }
                        
                        // 检测可疑User-Agent
                        String userAgent = extractUserAgent(info);
                        if (isSuspiciousUserAgent(userAgent)) {
                            metrics.suspiciousUserAgents++;
                        }
                        
                        // 检测可疑Referer
                        String referer = extractReferer(info);
                        if (isSuspiciousReferer(referer)) {
                            metrics.suspiciousReferers++;
                        }
                        
                        // 检测异常请求模式
                        if (isAbnormalRequestPattern(info)) {
                            metrics.abnormalRequestPatterns++;
                        }
                    }
                }
            }
        }
        
        // 计算比率
        for (ApplicationLayerMetrics metrics : metricsMap.values()) {
            metrics.sourceCount = metrics.sourceIPs.size();
            
            if (metrics.httpRequestCount > 0) {
                metrics.sqlInjectionRatio = (double) metrics.sqlInjectionAttempts / metrics.httpRequestCount;
                metrics.xssRatio = (double) metrics.xssAttempts / metrics.httpRequestCount;
                metrics.pathTraversalRatio = (double) metrics.pathTraversalAttempts / metrics.httpRequestCount;
                metrics.suspiciousUserAgentRatio = (double) metrics.suspiciousUserAgents / metrics.httpRequestCount;
                metrics.suspiciousRefererRatio = (double) metrics.suspiciousReferers / metrics.httpRequestCount;
                metrics.abnormalPatternRatio = (double) metrics.abnormalRequestPatterns / metrics.httpRequestCount;
            }
        }
        
        return metricsMap;
    }
    
    /**
     * 检测应用层攻击类型
     */
    private List<String> detectApplicationLayerAttacks(ApplicationLayerMetrics metrics) {
        List<String> attacks = new ArrayList<>();
        
        if (metrics.sqlInjectionRatio > config.getApplicationLayerSqlInjectionThreshold()) {
            attacks.add("SQL注入攻击");
        }
        
        if (metrics.xssRatio > config.getApplicationLayerXssThreshold()) {
            attacks.add("跨站脚本攻击(XSS)");
        }
        
        if (metrics.pathTraversalRatio > config.getApplicationLayerPathTraversalThreshold()) {
            attacks.add("路径遍历攻击");
        }
        
        if (metrics.suspiciousUserAgentRatio > config.getApplicationLayerSuspiciousUserAgentThreshold()) {
            attacks.add("可疑User-Agent攻击");
        }
        
        if (metrics.abnormalPatternRatio > config.getApplicationLayerAbnormalPatternThreshold()) {
            attacks.add("异常请求模式攻击");
        }
        
        return attacks;
    }
    
    /**
     * 获取攻击描述
     */
    private String getAttackDescription(String attackType, ApplicationLayerMetrics metrics) {
        switch (attackType) {
            case "SQL注入攻击":
                return String.format("检测到%d次SQL注入尝试，占比%.1f%%", 
                    metrics.sqlInjectionAttempts, metrics.sqlInjectionRatio * 100);
            case "跨站脚本攻击(XSS)":
                return String.format("检测到%d次XSS尝试，占比%.1f%%", 
                    metrics.xssAttempts, metrics.xssRatio * 100);
            case "路径遍历攻击":
                return String.format("检测到%d次路径遍历尝试，占比%.1f%%", 
                    metrics.pathTraversalAttempts, metrics.pathTraversalRatio * 100);
            case "可疑User-Agent攻击":
                return String.format("检测到%d个可疑User-Agent，占比%.1f%%", 
                    metrics.suspiciousUserAgents, metrics.suspiciousUserAgentRatio * 100);
            case "异常请求模式攻击":
                return String.format("检测到%d个异常请求模式，占比%.1f%%", 
                    metrics.abnormalRequestPatterns, metrics.abnormalPatternRatio * 100);
            default:
                return "检测到应用层攻击模式";
        }
    }
    
    /**
     * 检测SQL注入模式
     */
    private boolean containsSQLInjectionPattern(String text) {
        String[] patterns = {
            "' OR '", "' UNION ", "' SELECT ", "' DROP ", "' INSERT ", "' UPDATE ",
            "' DELETE ", "' EXEC ", "' XP_ ", "' sp_ ", "' WAITFOR ", "' SLEEP(",
            "' AND '", "' OR '", "' LIKE '", "' WHERE '", "' HAVING '", "' GROUP BY '"
        };
        
        for (String pattern : patterns) {
            if (text.toUpperCase().contains(pattern.toUpperCase())) {
                return true;
            }
        }
        return false;
    }
    
    /**
     * 检测XSS模式
     */
    private boolean containsXSSPattern(String text) {
        String[] patterns = {
            "<script>", "javascript:", "onload=", "onerror=", "onclick=",
            "<iframe>", "<img ", "<svg ", "<object>", "<embed>", "eval(",
            "document.cookie", "window.location", "alert(", "confirm("
        };
        
        for (String pattern : patterns) {
            if (text.toLowerCase().contains(pattern.toLowerCase())) {
                return true;
            }
        }
        return false;
    }
    
    /**
     * 检测路径遍历模式
     */
    private boolean containsPathTraversalPattern(String text) {
        String[] patterns = {
            "../", "..\\", "/etc/passwd", "/etc/shadow", "C:\\Windows\\",
            "../../", "....//", "....\\\\", "%2e%2e%2f", "%2e%2e%5c"
        };
        
        for (String pattern : patterns) {
            if (text.contains(pattern)) {
                return true;
            }
        }
        return false;
    }
    
    /**
     * 提取User-Agent
     */
    private String extractUserAgent(String httpInfo) {
        if (httpInfo.contains("User-Agent:")) {
            int start = httpInfo.indexOf("User-Agent:") + 11;
            int end = httpInfo.indexOf("\n", start);
            if (end > start) {
                return httpInfo.substring(start, end).trim();
            }
        }
        return null;
    }
    
    /**
     * 提取Referer
     */
    private String extractReferer(String httpInfo) {
        if (httpInfo.contains("Referer:")) {
            int start = httpInfo.indexOf("Referer:") + 8;
            int end = httpInfo.indexOf("\n", start);
            if (end > start) {
                return httpInfo.substring(start, end).trim();
            }
        }
        return null;
    }
    
    /**
     * 判断是否为可疑User-Agent
     */
    private boolean isSuspiciousUserAgent(String userAgent) {
        if (userAgent == null) return false;
        
        String[] suspiciousPatterns = {
            "sqlmap", "nikto", "w3af", "nessus", "metasploit", "burp",
            "nmap", "zap", "arachni", "wpscan", "skipfish", "wapiti"
        };
        
        for (String pattern : suspiciousPatterns) {
            if (userAgent.toLowerCase().contains(pattern.toLowerCase())) {
                return true;
            }
        }
        
        // 检查空或异常User-Agent
        return userAgent.isEmpty() || userAgent.length() > 500 || 
               userAgent.contains("Mozilla/4.0") && !userAgent.contains("compatible");
    }
    
    /**
     * 判断是否为可疑Referer
     */
    private boolean isSuspiciousReferer(String referer) {
        if (referer == null) return false;
        
        // 检查异常Referer
        return referer.contains("javascript:") || referer.contains("data:") ||
               referer.contains("vbscript:") || referer.startsWith("file://") ||
               referer.contains("localhost") && !referer.contains("127.0.0.1");
    }
    
    /**
     * 检测异常请求模式
     */
    private boolean isAbnormalRequestPattern(String httpInfo) {
        // 检查异常请求方法
        if (httpInfo.contains("TRACE ") || httpInfo.contains("TRACK ") || 
            httpInfo.contains("OPTIONS ") || httpInfo.contains("CONNECT ")) {
            return true;
        }
        
        // 检查异常URL长度
        if (httpInfo.length() > 2000) {
            return true;
        }
        
        // 检查异常参数
        if (httpInfo.contains("?") && httpInfo.indexOf("?") < 100) {
            int paramLength = httpInfo.length() - httpInfo.indexOf("?");
            if (paramLength > 1000) {
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * 应用层攻击指标类
     */
    private static class ApplicationLayerMetrics {
        int httpRequestCount = 0;
        int sourceCount = 0;
        int sqlInjectionAttempts = 0;
        int xssAttempts = 0;
        int pathTraversalAttempts = 0;
        int suspiciousUserAgents = 0;
        int suspiciousReferers = 0;
        int abnormalRequestPatterns = 0;
        double sqlInjectionRatio = 0;
        double xssRatio = 0;
        double pathTraversalRatio = 0;
        double suspiciousUserAgentRatio = 0;
        double suspiciousRefererRatio = 0;
        double abnormalPatternRatio = 0;
        Set<String> sourceIPs = new HashSet<>();
    }
}