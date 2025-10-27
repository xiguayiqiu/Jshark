package com.Jshark.detectors;

import com.Jshark.*;
import java.util.*;
import java.util.regex.Pattern;

/**
 * 恶意流量模式识别器 - 检测各种恶意网络流量模式
 */
public class MaliciousTrafficDetector {
    
    // 僵尸网络C&C通信模式
    private static final Pattern BOTNET_C2_PATTERN = Pattern.compile(
        "(?i)(\\b(botnet|command|control|cnc|irc|http://[^/]+/bot|/bot\\.[a-z]+)\\b)"
    );
    
    // 恶意软件通信模式
    private static final Pattern MALWARE_COMM_PATTERN = Pattern.compile(
        "(?i)(\\b(trojan|virus|worm|ransomware|spyware|keylogger|backdoor)\\b|/malware/|/payload/)"
    );
    
    // 数据泄露模式
    private static final Pattern DATA_EXFILTRATION_PATTERN = Pattern.compile(
        "(?i)(\\b(credit|card|password|secret|confidential|private|ssn|social\\s+security)\\b)"
    );
    
    // 加密挖矿流量模式
    private static final Pattern CRYPTO_MINING_PATTERN = Pattern.compile(
        "(?i)(\\b(mining|miner|crypto|bitcoin|ethereum|monero|xmr|stratum)\\b|/mining/|/pool/)"
    );
    
    // 代理隧道流量模式
    private static final Pattern PROXY_TUNNEL_PATTERN = Pattern.compile(
        "(?i)(\\b(proxy|tunnel|vpn|tor|socks|ssh\\s+-D)\\b|:1080|:9050|:8118)"
    );
    
    // 网络钓鱼模式
    private static final Pattern PHISHING_PATTERN = Pattern.compile(
        "(?i)(\\b(phishing|fake|login|password|bank|paypal|ebay|amazon)\\b|http://[^/]+/login|/phishing/)"
    );
    
    // 默认检测阈值
    private int botnetThreshold = 5;
    private int malwareThreshold = 3;
    private int dataExfiltrationThreshold = 2;
    private int cryptoMiningThreshold = 10;
    private int proxyTunnelThreshold = 20;
    private int phishingThreshold = 3;
    
    // 流量统计信息
    private Map<String, TrafficStatistics> trafficStats;
    private Map<String, SuspiciousBehavior> suspiciousBehaviors;
    
    public MaliciousTrafficDetector() {
        this.trafficStats = new HashMap<>();
        this.suspiciousBehaviors = new HashMap<>();
    }
    
    /**
     * 检测恶意流量模式
     */
    public List<MaliciousTrafficAlert> detectMaliciousTraffic(List<PacketInfo> packets) {
        List<MaliciousTrafficAlert> alerts = new ArrayList<>();
        
        if (packets == null || packets.isEmpty()) {
            return alerts;
        }
        
        // 分析每个数据包
        for (PacketInfo packet : packets) {
            String info = packet.getInfo();
            String details = packet.getDetails();
            
            if (info == null && details == null) continue;
            
            // 组合所有可用的文本信息
            String analysisText = (info != null ? info : "") + " " + (details != null ? details : "");
            
            // 检测各种恶意流量模式
            detectBotnetC2Traffic(alerts, packet, analysisText);
            detectMalwareCommunication(alerts, packet, analysisText);
            detectDataExfiltration(alerts, packet, analysisText);
            detectCryptocurrencyMining(alerts, packet, analysisText);
            detectProxyTunneling(alerts, packet, analysisText);
            detectPhishingTraffic(alerts, packet, analysisText);
            detectProtocolAnomalies(alerts, packet, analysisText);
            detectBehavioralAnomalies(alerts, packet);
        }
        
        // 基于统计信息检测异常行为
        detectStatisticalAnomalies(alerts);
        
        return alerts;
    }
    
    /**
     * 检测僵尸网络C&C通信
     */
    private void detectBotnetC2Traffic(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text) {
        if (BOTNET_C2_PATTERN.matcher(text).find()) {
            String sourceIP = packet.getSource();
            updateSuspiciousBehavior(sourceIP, "僵尸网络C&C");
            
            SuspiciousBehavior behavior = suspiciousBehaviors.get(sourceIP);
            if (behavior.botnetC2Count >= botnetThreshold) {
                alerts.add(new MaliciousTrafficAlert(
                    "僵尸网络C&C通信",
                    sourceIP,
                    packet.getDestination(),
                    "僵尸网络",
                    String.format("检测到来自 %s 的僵尸网络C&C通信", sourceIP),
                    "高",
                    System.currentTimeMillis(),
                    extractSuspiciousPattern(text, BOTNET_C2_PATTERN),
                    calculateConfidence(behavior.botnetC2Count, botnetThreshold)
                ));
            }
        }
    }
    
    /**
     * 检测恶意软件通信
     */
    private void detectMalwareCommunication(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text) {
        if (MALWARE_COMM_PATTERN.matcher(text).find()) {
            String sourceIP = packet.getSource();
            updateSuspiciousBehavior(sourceIP, "恶意软件");
            
            SuspiciousBehavior behavior = suspiciousBehaviors.get(sourceIP);
            if (behavior.malwareCommCount >= malwareThreshold) {
                alerts.add(new MaliciousTrafficAlert(
                    "恶意软件通信",
                    sourceIP,
                    packet.getDestination(),
                    "恶意软件",
                    String.format("检测到来自 %s 的恶意软件通信", sourceIP),
                    "高",
                    System.currentTimeMillis(),
                    extractSuspiciousPattern(text, MALWARE_COMM_PATTERN),
                    calculateConfidence(behavior.malwareCommCount, malwareThreshold)
                ));
            }
        }
    }
    
    /**
     * 检测数据泄露
     */
    private void detectDataExfiltration(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text) {
        if (DATA_EXFILTRATION_PATTERN.matcher(text).find()) {
            String sourceIP = packet.getSource();
            updateSuspiciousBehavior(sourceIP, "数据泄露");
            
            SuspiciousBehavior behavior = suspiciousBehaviors.get(sourceIP);
            if (behavior.dataExfiltrationCount >= dataExfiltrationThreshold) {
                alerts.add(new MaliciousTrafficAlert(
                    "数据泄露尝试",
                    sourceIP,
                    packet.getDestination(),
                    "数据安全",
                    String.format("检测到来自 %s 的数据泄露尝试", sourceIP),
                    "高",
                    System.currentTimeMillis(),
                    extractSuspiciousPattern(text, DATA_EXFILTRATION_PATTERN),
                    calculateConfidence(behavior.dataExfiltrationCount, dataExfiltrationThreshold)
                ));
            }
        }
    }
    
    /**
     * 检测加密挖矿流量
     */
    private void detectCryptocurrencyMining(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text) {
        if (CRYPTO_MINING_PATTERN.matcher(text).find()) {
            String sourceIP = packet.getSource();
            updateSuspiciousBehavior(sourceIP, "加密挖矿");
            
            SuspiciousBehavior behavior = suspiciousBehaviors.get(sourceIP);
            if (behavior.cryptoMiningCount >= cryptoMiningThreshold) {
                alerts.add(new MaliciousTrafficAlert(
                    "加密挖矿流量",
                    sourceIP,
                    packet.getDestination(),
                    "资源滥用",
                    String.format("检测到来自 %s 的加密挖矿流量", sourceIP),
                    "中",
                    System.currentTimeMillis(),
                    extractSuspiciousPattern(text, CRYPTO_MINING_PATTERN),
                    calculateConfidence(behavior.cryptoMiningCount, cryptoMiningThreshold)
                ));
            }
        }
    }
    
    /**
     * 检测代理隧道流量
     */
    private void detectProxyTunneling(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text) {
        if (PROXY_TUNNEL_PATTERN.matcher(text).find()) {
            String sourceIP = packet.getSource();
            updateSuspiciousBehavior(sourceIP, "代理隧道");
            
            SuspiciousBehavior behavior = suspiciousBehaviors.get(sourceIP);
            if (behavior.proxyTunnelCount >= proxyTunnelThreshold) {
                alerts.add(new MaliciousTrafficAlert(
                    "代理隧道流量",
                    sourceIP,
                    packet.getDestination(),
                    "网络隧道",
                    String.format("检测到来自 %s 的代理隧道流量", sourceIP),
                    "中",
                    System.currentTimeMillis(),
                    extractSuspiciousPattern(text, PROXY_TUNNEL_PATTERN),
                    calculateConfidence(behavior.proxyTunnelCount, proxyTunnelThreshold)
                ));
            }
        }
    }
    
    /**
     * 检测网络钓鱼流量
     */
    private void detectPhishingTraffic(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text) {
        if (PHISHING_PATTERN.matcher(text).find()) {
            String sourceIP = packet.getSource();
            updateSuspiciousBehavior(sourceIP, "网络钓鱼");
            
            SuspiciousBehavior behavior = suspiciousBehaviors.get(sourceIP);
            if (behavior.phishingCount >= phishingThreshold) {
                alerts.add(new MaliciousTrafficAlert(
                    "网络钓鱼流量",
                    sourceIP,
                    packet.getDestination(),
                    "社会工程",
                    String.format("检测到来自 %s 的网络钓鱼流量", sourceIP),
                    "高",
                    System.currentTimeMillis(),
                    extractSuspiciousPattern(text, PHISHING_PATTERN),
                    calculateConfidence(behavior.phishingCount, phishingThreshold)
                ));
            }
        }
    }
    
    /**
     * 检测协议异常
     */
    private void detectProtocolAnomalies(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text) {
        String protocol = packet.getProtocol();
        int length = packet.getLength();
        
        // 检测异常DNS流量
        if (protocol.equals("DNS")) {
            detectDNSAnomalies(alerts, packet, text, length);
        }
        
        // 检测异常HTTP流量
        else if (protocol.equals("HTTP")) {
            detectHTTPAnomalies(alerts, packet, text, length);
        }
        
        // 检测异常TCP流量
        else if (protocol.equals("TCP")) {
            detectTCPAnomalies(alerts, packet, text, length);
        }
        
        // 检测异常UDP流量
        else if (protocol.equals("UDP")) {
            detectUDPAnomalies(alerts, packet, text, length);
        }
    }
    
    /**
     * 检测DNS异常
     */
    private void detectDNSAnomalies(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text, int length) {
        // 检测DNS隧道
        if (length > 1000 && text.contains("TXT")) {
            alerts.add(new MaliciousTrafficAlert(
                "DNS隧道检测",
                packet.getSource(),
                packet.getDestination(),
                "DNS协议",
                String.format("检测到来自 %s 的DNS隧道活动", packet.getSource()),
                "高",
                System.currentTimeMillis(),
                "大容量DNS TXT记录",
                0.8
            ));
        }
        
        // 检测DNS放大攻击
        if (length > 500 && text.contains("ANY")) {
            alerts.add(new MaliciousTrafficAlert(
                "DNS放大攻击",
                packet.getSource(),
                packet.getDestination(),
                "DNS协议",
                String.format("检测到来自 %s 的DNS放大攻击", packet.getSource()),
                "高",
                System.currentTimeMillis(),
                "DNS ANY查询",
                0.7
            ));
        }
    }
    
    /**
     * 检测HTTP异常
     */
    private void detectHTTPAnomalies(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text, int length) {
        // 检测HTTP慢速攻击
        if (length < 100 && text.contains("GET") && text.contains("Keep-Alive")) {
            String sourceIP = packet.getSource();
            updateSuspiciousBehavior(sourceIP, "HTTP慢速攻击");
            
            SuspiciousBehavior behavior = suspiciousBehaviors.get(sourceIP);
            if (behavior.httpSlowAttackCount > 5) {
                alerts.add(new MaliciousTrafficAlert(
                    "HTTP慢速攻击",
                    sourceIP,
                    packet.getDestination(),
                    "HTTP协议",
                    String.format("检测到来自 %s 的HTTP慢速攻击", sourceIP),
                    "中",
                    System.currentTimeMillis(),
                    "小包HTTP请求",
                    calculateConfidence(behavior.httpSlowAttackCount, 5)
                ));
            }
        }
        
        // 检测异常User-Agent
        if (text.contains("User-Agent:") && 
            (text.contains("bot") || text.contains("crawler") || text.contains("scanner"))) {
            alerts.add(new MaliciousTrafficAlert(
                "可疑User-Agent",
                packet.getSource(),
                packet.getDestination(),
                "HTTP协议",
                String.format("检测到来自 %s 的可疑User-Agent", packet.getSource()),
                "低",
                System.currentTimeMillis(),
                "机器人/爬虫标识",
                0.6
            ));
        }
    }
    
    /**
     * 检测TCP异常
     */
    private void detectTCPAnomalies(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text, int length) {
        // 检测TCP标志异常
        if (text.contains("[SYN]") && text.contains("[FIN]")) {
            alerts.add(new MaliciousTrafficAlert(
                "TCP标志异常",
                packet.getSource(),
                packet.getDestination(),
                "TCP协议",
                String.format("检测到来自 %s 的TCP标志异常", packet.getSource()),
                "中",
                System.currentTimeMillis(),
                "SYN+FIN组合",
                0.7
            ));
        }
        
        // 检测TCP窗口大小异常
        if (text.contains("Win=") && text.matches(".*Win=[0-9]{1,3}\\b.*")) {
            alerts.add(new MaliciousTrafficAlert(
                "TCP窗口大小异常",
                packet.getSource(),
                packet.getDestination(),
                "TCP协议",
                String.format("检测到来自 %s 的TCP窗口大小异常", packet.getSource()),
                "低",
                System.currentTimeMillis(),
                "小窗口大小",
                0.5
            ));
        }
    }
    
    /**
     * 检测UDP异常
     */
    private void detectUDPAnomalies(List<MaliciousTrafficAlert> alerts, PacketInfo packet, String text, int length) {
        // 检测UDP放大攻击
        if (length > 1000 && (text.contains("NTP") || text.contains("SNMP") || text.contains("Memcached"))) {
            alerts.add(new MaliciousTrafficAlert(
                "UDP放大攻击",
                packet.getSource(),
                packet.getDestination(),
                "UDP协议",
                String.format("检测到来自 %s 的UDP放大攻击", packet.getSource()),
                "高",
                System.currentTimeMillis(),
                "大容量UDP响应",
                0.8
            ));
        }
    }
    
    /**
     * 检测行为异常
     */
    private void detectBehavioralAnomalies(List<MaliciousTrafficAlert> alerts, PacketInfo packet) {
        String sourceIP = packet.getSource();
        TrafficStatistics stats = trafficStats.get(sourceIP);
        
        if (stats != null) {
            // 检测连接频率异常
            if (stats.connectionsPerMinute > 100) {
                alerts.add(new MaliciousTrafficAlert(
                    "高频连接",
                    sourceIP,
                    "多个目标",
                    "连接行为",
                    String.format("检测到来自 %s 的高频连接：%d 连接/分钟", sourceIP, stats.connectionsPerMinute),
                    "中",
                    System.currentTimeMillis(),
                    "异常连接频率",
                    Math.min(stats.connectionsPerMinute / 100.0, 1.0)
                ));
            }
            
            // 检测端口扫描行为
            if (stats.uniquePortsPerMinute > 50) {
                alerts.add(new MaliciousTrafficAlert(
                    "端口扫描行为",
                    sourceIP,
                    "多个端口",
                    "扫描行为",
                    String.format("检测到来自 %s 的端口扫描：%d 端口/分钟", sourceIP, stats.uniquePortsPerMinute),
                    "高",
                    System.currentTimeMillis(),
                    "多端口访问",
                    Math.min(stats.uniquePortsPerMinute / 50.0, 1.0)
                ));
            }
            
            // 检测协议分布异常
            if (stats.protocolDiversity > 5) {
                alerts.add(new MaliciousTrafficAlert(
                    "多协议通信",
                    sourceIP,
                    "多个协议",
                    "通信行为",
                    String.format("检测到来自 %s 的多协议通信：%d 种协议", sourceIP, stats.protocolDiversity),
                    "中",
                    System.currentTimeMillis(),
                    "协议多样性",
                    Math.min(stats.protocolDiversity / 5.0, 1.0)
                ));
            }
        }
    }
    
    /**
     * 检测统计异常
     */
    private void detectStatisticalAnomalies(List<MaliciousTrafficAlert> alerts) {
        long currentTime = System.currentTimeMillis();
        
        for (Map.Entry<String, SuspiciousBehavior> entry : suspiciousBehaviors.entrySet()) {
            String sourceIP = entry.getKey();
            SuspiciousBehavior behavior = entry.getValue();
            
            // 检测多向量恶意行为
            int totalMaliciousActivities = behavior.botnetC2Count + behavior.malwareCommCount + 
                                         behavior.dataExfiltrationCount + behavior.cryptoMiningCount + 
                                         behavior.proxyTunnelCount + behavior.phishingCount;
            
            if (totalMaliciousActivities > 15 && (currentTime - behavior.firstActivityTime) < 900000) { // 15分钟内
                alerts.add(new MaliciousTrafficAlert(
                    "多向量恶意活动",
                    sourceIP,
                    "多个目标",
                    "综合恶意行为",
                    String.format("检测到来自 %s 的多向量恶意活动：%d 次可疑行为", sourceIP, totalMaliciousActivities),
                    "高",
                    currentTime,
                    "多向量攻击模式",
                    Math.min(totalMaliciousActivities / 15.0, 1.0)
                ));
            }
        }
    }
    
    /**
     * 更新流量统计信息
     */
    private void updateTrafficStatistics(List<PacketInfo> packets) {
        long currentMinute = System.currentTimeMillis() / 60000; // 每分钟的时间戳
        
        for (PacketInfo packet : packets) {
            String sourceIP = packet.getSource();
            TrafficStatistics stats = trafficStats.computeIfAbsent(sourceIP, 
                k -> new TrafficStatistics(sourceIP, currentMinute));
            
            // 如果进入新的一分钟，重置计数器
            if (currentMinute != stats.currentMinute) {
                stats.resetCounters(currentMinute);
            }
            
            // 更新统计信息
            stats.totalPackets++;
            stats.totalBytes += packet.getLength();
            
            // 更新端口统计
            String packetProtocol = packet.getProtocol();
            if (packetProtocol != null && (packetProtocol.equals("TCP") || packetProtocol.equals("UDP"))) {
                String destination = packet.getDestination();
                if (destination != null && destination.contains(":")) {
                    try {
                        String portStr = destination.substring(destination.lastIndexOf(":") + 1);
                        int port = Integer.parseInt(portStr);
                        stats.uniquePorts.add(port);
                    } catch (NumberFormatException e) {
                        // 端口号解析失败，跳过
                    }
                }
            }
            
            stats.protocols.add(packet.getProtocol());
            
            // 计算每分钟的连接数
            stats.connectionsPerMinute++;
            stats.uniquePortsPerMinute = stats.uniquePorts.size();
            stats.protocolDiversity = stats.protocols.size();
        }
    }
    
    /**
     * 更新可疑行为统计
     */
    private void updateSuspiciousBehavior(String sourceIP, String behaviorType) {
        SuspiciousBehavior behavior = suspiciousBehaviors.computeIfAbsent(sourceIP, 
            k -> new SuspiciousBehavior(sourceIP));
        
        switch (behaviorType) {
            case "僵尸网络C&C":
                behavior.botnetC2Count++;
                break;
            case "恶意软件":
                behavior.malwareCommCount++;
                break;
            case "数据泄露":
                behavior.dataExfiltrationCount++;
                break;
            case "加密挖矿":
                behavior.cryptoMiningCount++;
                break;
            case "代理隧道":
                behavior.proxyTunnelCount++;
                break;
            case "网络钓鱼":
                behavior.phishingCount++;
                break;
            case "HTTP慢速攻击":
                behavior.httpSlowAttackCount++;
                break;
        }
        
        behavior.lastActivityTime = System.currentTimeMillis();
        if (behavior.firstActivityTime == 0) {
            behavior.firstActivityTime = behavior.lastActivityTime;
        }
    }
    
    /**
     * 计算置信度
     */
    private double calculateConfidence(int count, int threshold) {
        return Math.min(count / (double) threshold, 1.0);
    }
    
    /**
     * 提取可疑模式
     */
    private String extractSuspiciousPattern(String text, Pattern pattern) {
        java.util.regex.Matcher matcher = pattern.matcher(text);
        if (matcher.find()) {
            String match = matcher.group();
            return match.length() > 50 ? match.substring(0, 50) + "..." : match;
        }
        return "未知模式";
    }
    
    /**
     * 流量统计信息类
     */
    private static class TrafficStatistics {
        String sourceIP;
        long currentMinute;
        int totalPackets = 0;
        long totalBytes = 0;
        Set<Integer> uniquePorts = new HashSet<>();
        Set<String> protocols = new HashSet<>();
        int connectionsPerMinute = 0;
        int uniquePortsPerMinute = 0;
        int protocolDiversity = 0;
        
        TrafficStatistics(String sourceIP, long currentMinute) {
            this.sourceIP = sourceIP;
            this.currentMinute = currentMinute;
        }
        
        void resetCounters(long newMinute) {
            this.currentMinute = newMinute;
            this.connectionsPerMinute = 0;
            this.uniquePorts.clear();
            this.protocols.clear();
        }
    }
    
    /**
     * 可疑行为统计类
     */
    private static class SuspiciousBehavior {
        String sourceIP;
        int botnetC2Count = 0;
        int malwareCommCount = 0;
        int dataExfiltrationCount = 0;
        int cryptoMiningCount = 0;
        int proxyTunnelCount = 0;
        int phishingCount = 0;
        int httpSlowAttackCount = 0;
        long firstActivityTime = 0;
        long lastActivityTime = 0;
        
        SuspiciousBehavior(String sourceIP) {
            this.sourceIP = sourceIP;
        }
    }
    
    /**
     * 恶意流量警报类
     */
    public static class MaliciousTrafficAlert {
        private String alertType;
        private String sourceIP;
        private String target;
        private String affectedComponent;
        private String description;
        private String severity;
        private long timestamp;
        private String suspiciousPattern;
        private double confidence;
        
        public MaliciousTrafficAlert(String alertType, String sourceIP, String target, 
                                   String affectedComponent, String description, 
                                   String severity, long timestamp, String suspiciousPattern,
                                   double confidence) {
            this.alertType = alertType;
            this.sourceIP = sourceIP;
            this.target = target;
            this.affectedComponent = affectedComponent;
            this.description = description;
            this.severity = severity;
            this.timestamp = timestamp;
            this.suspiciousPattern = suspiciousPattern;
            this.confidence = confidence;
        }
        
        // Getters
        public String getAlertType() { return alertType; }
        public String getSourceIP() { return sourceIP; }
        public String getTarget() { return target; }
        public String getAffectedComponent() { return affectedComponent; }
        public String getDescription() { return description; }
        public String getSeverity() { return severity; }
        public long getTimestamp() { return timestamp; }
        public String getSuspiciousPattern() { return suspiciousPattern; }
        public double getConfidence() { return confidence; }
    }
}