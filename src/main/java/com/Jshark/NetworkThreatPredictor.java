package com.Jshark;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.logging.Logger;
import com.Jshark.config.RuleConfiguration;

/**
 * 网络威胁预测器 - 分析网络数据包payload，集成传统方法和高级机器学习/规则引擎，
 * 实现更准确的网络安全威胁识别
 */
public class NetworkThreatPredictor {
    
    // 配置相关
    private RuleConfiguration config;
    private ConfigManager configManager;
    
    // 为了兼容原有代码的常量引用，我们保留这些常量，但内部使用配置值
    private static final int DEFAULT_PORT_SCAN_THRESHOLD = 15;
    private static final int DEFAULT_BRUTE_FORCE_THRESHOLD = 8;
    private static final int DEFAULT_DDOS_THRESHOLD = 150;
    private static final long DEFAULT_TIME_WINDOW_MS = 60000;
    private static final int DEFAULT_DNS_PACKET_THRESHOLD = 30;
    private static final int DEFAULT_DNS_RESPONSE_SIZE_THRESHOLD = 2000;
    private static final int DEFAULT_LARGE_PACKET_SIZE_THRESHOLD = 3000;
    private static final int DEFAULT_DATA_TRANSFER_THRESHOLD = 500000;
    private static final int DEFAULT_ENCRYPTED_PACKET_THRESHOLD = 10;
    
    // 存储统计信息
    private Map<String, AttackStatistics> statisticsMap = new ConcurrentHashMap<>();
    private List<DetectedThreat> detectedThreats;
    
    // 高级威胁检测引擎 - 集成机器学习和规则引擎
    private ThreatDetectionEngine advancedDetectionEngine;
    private static final Logger logger = Logger.getLogger(NetworkThreatPredictor.class.getName());
    // 这些属性现在从配置中获取
    private boolean useAdvancedDetection;
    private boolean hybridMode; // 混合模式：同时使用传统方法和高级引擎
    
    /**
     * 默认构造函数，使用默认配置文件
     */
    public NetworkThreatPredictor() {
        this(new ConfigManager());
    }
    
    /**
     * 使用自定义配置文件路径的构造函数
     * @param configPath 配置文件路径
     */
    public NetworkThreatPredictor(String configPath) {
        this(new ConfigManager(configPath));
    }
    
    /**
     * 使用指定的ConfigManager
     * @param configManager 配置管理器实例
     */
    public NetworkThreatPredictor(ConfigManager configManager) {
        this.statisticsMap = new ConcurrentHashMap<>();
        this.detectedThreats = Collections.synchronizedList(new ArrayList<>());
        this.configManager = configManager;
        
        // 加载配置
        loadConfiguration();
        
        // 根据配置初始化
        if (useAdvancedDetection) {
            try {
                advancedDetectionEngine = new ThreatDetectionEngine(true, true, config);
                logger.info("高级威胁检测引擎初始化成功");
            } catch (Exception e) {
                logger.severe("高级威胁检测引擎初始化失败: " + e.getMessage());
                this.useAdvancedDetection = false;
            }
        }
    }
    
    /**
     * 构造函数，允许配置检测模式（兼容原有代码）
     * @param useAdvancedDetection 是否使用高级检测引擎
     * @param hybridMode 是否使用混合模式（同时使用传统方法和高级引擎）
     */
    public NetworkThreatPredictor(boolean useAdvancedDetection, boolean hybridMode) {
        this(); // 先初始化配置
        this.useAdvancedDetection = useAdvancedDetection;
        this.hybridMode = hybridMode;
        
        // 更新配置对象中的值
        if (config != null) {
            config.setUseAdvancedDetection(useAdvancedDetection);
            config.setHybridMode(hybridMode);
        }
        
        if (useAdvancedDetection && advancedDetectionEngine == null) {
            try {
                advancedDetectionEngine = new ThreatDetectionEngine(true, true, config);
                logger.info("高级威胁检测引擎初始化成功");
            } catch (Exception e) {
                logger.severe("高级威胁检测引擎初始化失败: " + e.getMessage());
                this.useAdvancedDetection = false;
            }
        }
    }
    
    /**
     * 加载配置
     */
    private void loadConfiguration() {
        config = configManager.loadConfig();
        if (config != null) {
            this.useAdvancedDetection = config.isUseAdvancedDetection();
            this.hybridMode = config.isHybridMode();
            logger.info("配置加载完成，威胁检测规则已更新");
        } else {
            logger.warning("配置加载失败，使用默认值");
            config = RuleConfiguration.getDefaultConfig();
        }
    }
    
    /**
     * 重新加载配置
     */
    public void reloadConfiguration() {
        loadConfiguration();
    }
    
    /**
     * 从指定路径重新加载配置
     * @param configPath 配置文件路径
     */
    public void reloadConfiguration(String configPath) {
        try {
            // 创建新的ConfigManager实例来加载指定路径的配置
            this.configManager = new ConfigManager(configPath);
            loadConfiguration();
            logger.info("配置文件已重新加载: " + configPath);
        } catch (Exception e) {
            logger.severe("重新加载配置文件失败: " + e.getMessage());
            throw new RuntimeException("配置文件加载失败", e);
        }
    }
    
    /**
     * 分析数据包并检测威胁
     */
    public List<DetectedThreat> analyzePackets(List<PacketInfo> packets) {
        detectedThreats.clear();
        
        if (packets == null || packets.isEmpty()) {
            return detectedThreats;
        }
        
        // 根据配置选择检测模式
        if (useAdvancedDetection) {
            if (hybridMode) {
                // 混合模式：同时使用传统方法和高级引擎
                logger.info("使用混合模式进行威胁检测");
                
                // 传统方法检测
                Map<String, List<PacketInfo>> timeWindowPackets = groupPacketsByTimeWindow(packets);
                detectPortScans(timeWindowPackets);
                detectBruteForceAttacks(timeWindowPackets);
                detectDDoSAttacks(timeWindowPackets);
                detectReflectionAmplification(timeWindowPackets);
                detectInjectionAttacks(timeWindowPackets);
                detectDataTheftAttacks(timeWindowPackets);
                
                // 高级引擎检测并合并结果
                integrateAdvancedDetectionResults(packets);
            } else {
                // 仅使用高级引擎
                logger.info("仅使用高级威胁检测引擎");
                useAdvancedDetectionOnly(packets);
            }
        } else {
            // 仅使用传统方法
            logger.info("仅使用传统方法进行威胁检测");
            Map<String, List<PacketInfo>> timeWindowPackets = groupPacketsByTimeWindow(packets);
            detectPortScans(timeWindowPackets);
            detectBruteForceAttacks(timeWindowPackets);
            detectDDoSAttacks(timeWindowPackets);
            detectReflectionAmplification(timeWindowPackets);
            detectInjectionAttacks(timeWindowPackets);
            detectDataTheftAttacks(timeWindowPackets);
        }
        
        return detectedThreats;
    }
    
    /**
     * 将数据包按时间窗口分组
     */
    private Map<String, List<PacketInfo>> groupPacketsByTimeWindow(List<PacketInfo> packets) {
        long timeWindowMs = config != null ? config.getTimeWindowMs() : DEFAULT_TIME_WINDOW_MS;
        return packets.stream()
                .collect(Collectors.groupingBy(packet -> {
                    long timeWindow = packet.getTimestamp() / timeWindowMs;
                    return Long.toString(timeWindow);
                }));
    }
    
    /**
     * 检测端口扫描 - 优化版，减少误报
     */
    private void detectPortScans(Map<String, List<PacketInfo>> timeWindowPackets) {
        // 检查是否启用了端口扫描检测
        if (config != null && !config.isEnablePortScanDetection()) {
            return;
        }
        
        // 获取配置的阈值
        int portScanThreshold = config != null ? config.getPortScanThreshold() : DEFAULT_PORT_SCAN_THRESHOLD;
        
        // 统计每个源IP访问的唯一目标端口
        Map<String, Set<Integer>> sourceToPorts = new HashMap<>();
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                // 主要关注TCP连接尝试
                if ("TCP".equals(packet.getProtocol())) {
                    String source = packet.getSource();
                    int port = extractDestinationPort(packet);
                    
                    if (port > 0) {
                        sourceToPorts.computeIfAbsent(source, k -> new HashSet<>()).add(port);
                    }
                }
            }
        }
        
        // 检测端口扫描 - 增加阈值并添加上下文判断
        for (Map.Entry<String, Set<Integer>> entry : sourceToPorts.entrySet()) {
            String sourceIP = entry.getKey();
            Set<Integer> targetPorts = entry.getValue();
            
            // 只有扫描了足够多的端口才认为是端口扫描
            // 并且考虑端口的分布特征（随机扫描 vs 顺序扫描）
            if (targetPorts.size() > portScanThreshold) {
                // 计算端口分布特征，减少误报
                boolean isLikelyPortScan = analyzePortDistribution(targetPorts);
                
                if (isLikelyPortScan) {
                    detectedThreats.add(new DetectedThreat(
                        "端口扫描攻击",
                        sourceIP,
                        "多个目标端口",
                        "侦察类攻击",
                        String.format("检测到来自 %s 的端口扫描：尝试访问 %d 个不同端口", 
                                    sourceIP, targetPorts.size()),
                        System.currentTimeMillis(),
                        "中"
                    ));
                    
                    // 更新统计信息 - 收集该源IP的所有相关数据包并更新统计
                    List<PacketInfo> sourcePackets = new ArrayList<>();
                    for (List<PacketInfo> packets : timeWindowPackets.values()) {
                        for (PacketInfo packet : packets) {
                            if (sourceIP.equals(packet.getSource())) {
                                sourcePackets.add(packet);
                            }
                        }
                    }
                    statisticsMap.computeIfAbsent(sourceIP, k -> new AttackStatistics())
                                 .updateStatistics(sourcePackets);
                }
            }
        }
    }
    
    /**
     * 分析端口分布特征，判断是否为端口扫描
     */
    private boolean analyzePortDistribution(Set<Integer> ports) {
        // 转换为列表并排序
        List<Integer> sortedPorts = new ArrayList<>(ports);
        Collections.sort(sortedPorts);
        
        // 检查是否有明显的随机扫描特征
        int gapCount = 0;
        int largeGapCount = 0;
        
        for (int i = 1; i < sortedPorts.size(); i++) {
            int gap = sortedPorts.get(i) - sortedPorts.get(i-1);
            
            if (gap > 1) {
                gapCount++;
                if (gap > 100) {
                    largeGapCount++;
                }
            }
        }
        
        // 扫描特征：
        // 1. 大量不连续的端口
        // 2. 存在很多大间隔
        // 3. 端口分布范围广
        boolean hasDiscontinuousPorts = gapCount > ports.size() * 0.8;
        boolean hasLargeGaps = largeGapCount > 5;
        boolean hasWideRange = sortedPorts.size() > 0 && 
                              (sortedPorts.get(sortedPorts.size()-1) - sortedPorts.get(0)) > 10000;
        
        // 至少满足两个特征才认为是扫描
        int score = 0;
        if (hasDiscontinuousPorts) score++;
        if (hasLargeGaps) score++;
        if (hasWideRange) score++;
        
        return score >= 2;
    }
    
    /**
     * 检测暴力破解攻击 - 优化版，减少误报
     */
    private void detectBruteForceAttacks(Map<String, List<PacketInfo>> timeWindowPackets) {
        // 检查是否启用了暴力破解检测
        if (config != null && !config.isEnableBruteForceDetection()) {
            return;
        }
        
        int bruteForceThreshold = config != null ? config.getBruteForceThreshold() : DEFAULT_BRUTE_FORCE_THRESHOLD;
        Map<String, Map<String, Integer>> failedLoginAttempts = new HashMap<>();
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                String protocol = packet.getProtocol();
                String info = packet.getInfo() != null ? packet.getInfo() : "";
                
                // 检测常见的登录服务的失败尝试
                boolean isLoginService = protocol.equals("TCP") && 
                                       (isPortForService(packet, "SSH") || 
                                        isPortForService(packet, "FTP") || 
                                        isPortForService(packet, "TELNET") || 
                                        isPortForService(packet, "RDP"));
                
                if (isLoginService && (info.toLowerCase().contains("fail") || 
                    info.toLowerCase().contains("denied") || 
                    info.toLowerCase().contains("invalid") || 
                    info.toLowerCase().contains("authentication") ||
                    info.toLowerCase().contains("wrong") ||
                    info.toLowerCase().contains("incorrect"))) {
                    String source = packet.getSource();
                    String target = packet.getDestination();
                    
                    failedLoginAttempts.computeIfAbsent(source, k -> new HashMap<>())
                                      .put(target, failedLoginAttempts.getOrDefault(source, new HashMap<>())
                                                                     .getOrDefault(target, 0) + 1);
                }
            }
        }
        
        // 检测暴力破解攻击
        for (Map.Entry<String, Map<String, Integer>> sourceEntry : failedLoginAttempts.entrySet()) {
            String sourceIP = sourceEntry.getKey();
            
            for (Map.Entry<String, Integer> targetEntry : sourceEntry.getValue().entrySet()) {
                String targetIP = targetEntry.getKey();
                int attemptCount = targetEntry.getValue();
                
                // 只有足够多的失败尝试才认为是暴力破解
                if (attemptCount > bruteForceThreshold) {
                    detectedThreats.add(new DetectedThreat(
                        "暴力破解攻击",
                        sourceIP,
                        targetIP,
                        "访问控制攻击",
                        String.format("检测到来自 %s 对 %s 的暴力破解攻击：%d 次失败登录尝试", 
                                    sourceIP, targetIP, attemptCount),
                        System.currentTimeMillis(),
                        "高"
                    ));
                }
            }
        }
    }
    
    /**
     * 检查端口是否为特定服务的端口
     */
    private boolean isPortForService(PacketInfo packet, String service) {
        int port = extractDestinationPort(packet);
        
        switch (service) {
            case "SSH":
                return port == 22;
            case "FTP":
                return port == 21;
            case "TELNET":
                return port == 23;
            case "RDP":
                return port == 3389;
            case "HTTP":
                return port == 80 || port == 8080 || port == 8008;
            case "HTTPS":
                return port == 443 || port == 8443;
            case "SMTP":
                return port == 25 || port == 587 || port == 465;
            case "POP3":
                return port == 110 || port == 995;
            case "IMAP":
                return port == 143 || port == 993;
            default:
                return false;
        }
    }
    
    /**
     * 检测DDoS攻击
     */
    private void detectDDoSAttacks(Map<String, List<PacketInfo>> timeWindowPackets) {
        // 检查是否启用了DDoS检测
        if (config != null && !config.isEnableDDoSDetection()) {
            return;
        }
        
        int ddosThreshold = config != null ? config.getDdosThreshold() : DEFAULT_DDOS_THRESHOLD;
        Map<String, Integer> packetCountByTarget = new HashMap<>();
        Map<String, Set<String>> sourceIPsByTarget = new HashMap<>();
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                String target = packet.getDestination();
                String source = packet.getSource();
                packetCountByTarget.put(target, packetCountByTarget.getOrDefault(target, 0) + 1);
                sourceIPsByTarget.computeIfAbsent(target, k -> new HashSet<>()).add(source);
            }
        }
        
        for (Map.Entry<String, Integer> entry : packetCountByTarget.entrySet()) {
            String targetIP = entry.getKey();
            int packetCount = entry.getValue();
            int sourceCount = sourceIPsByTarget.getOrDefault(targetIP, Collections.emptySet()).size();
            
            if (packetCount > ddosThreshold) {
                // 检测不同类型的DDoS
                boolean isSYNFlood = isSYNFloodAttack(timeWindowPackets, targetIP);
                boolean isUDPFlood = isUDPFloodAttack(timeWindowPackets, targetIP);
                boolean isICMPFlood = isICMPFloodAttack(timeWindowPackets, targetIP);
                
                String attackType = "DDoS攻击";
                if (isSYNFlood) attackType = "SYN Flood攻击";
                else if (isUDPFlood) attackType = "UDP Flood攻击";
                else if (isICMPFlood) attackType = "ICMP Flood攻击";
                
                detectedThreats.add(new DetectedThreat(
                    attackType,
                    "多个源IP",
                    targetIP,
                    "拒绝服务类攻击",
                    String.format("检测到针对 %s 的DDoS攻击，%d个源IP发送了%d个数据包", 
                                targetIP, sourceCount, packetCount),
                    System.currentTimeMillis(),
                    "高"
                ));
            }
        }
    }
    
    private boolean isSYNFloodAttack(Map<String, List<PacketInfo>> timeWindowPackets, String targetIP) {
        int synCount = 0;
        int ackCount = 0;
        int resetCount = 0;
        int finCount = 0;
        Set<String> uniqueSources = new HashSet<>();
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                if (targetIP.equals(packet.getDestination()) && packet.getProtocol().equals("TCP")) {
                    String info = packet.getInfo();
                    if (info != null) {
                        if (info.contains("SYN") && !info.contains("ACK")) {
                            synCount++;
                            // 记录源IP以检测分布式攻击特征
                            uniqueSources.add(packet.getSource());
                        }
                        if (info.contains("ACK")) ackCount++;
                        if (info.contains("RST")) resetCount++;
                        if (info.contains("FIN")) finCount++;
                    }
                }
            }
        }
        
        // SYN洪水的特征：
        // 1. SYN包数量显著多于ACK包（比例小于5%）
        // 2. SYN包数量足够多（大于50个）
        // 3. 来自多个不同源IP（分布式特征）
        // 4. RST和FIN包比例很低
        double ackRatio = synCount > 0 ? (double)ackCount / synCount : 0;
        double resetFinRatio = synCount > 0 ? (double)(resetCount + finCount) / synCount : 0;
        
        return synCount > 50 && 
               ackRatio < 0.05 && 
               uniqueSources.size() > synCount * 0.8 && // 大部分是不同源
               resetFinRatio < 0.1;
    }
    
    private boolean isUDPFloodAttack(Map<String, List<PacketInfo>> timeWindowPackets, String targetIP) {
        int udpCount = 0;
        int uniquePortCount = 0;
        Set<Integer> targetPorts = new HashSet<>();
        Set<String> uniqueSources = new HashSet<>();
        long totalBytes = 0;
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                if (targetIP.equals(packet.getDestination()) && packet.getProtocol().equals("UDP")) {
                    udpCount++;
                    uniqueSources.add(packet.getSource());
                    totalBytes += packet.getLength();
                    
                    // 提取目标端口
                    int port = extractDestinationPort(packet);
                    if (port > 0) {
                        targetPorts.add(port);
                    }
                }
            }
        }
        
        uniquePortCount = targetPorts.size();
        double avgPortPerSource = udpCount > 0 ? (double)udpCount / uniqueSources.size() : 0;
        double avgBytesPerPacket = udpCount > 0 ? (double)totalBytes / udpCount : 0;
        
        // UDP洪水特征：
        // 1. 大量UDP数据包（>100）
        // 2. 来自多个源IP
        // 3. 可能有两种模式：
        //    a. 随机端口洪水：数据包分散在多个端口（每个源对应多个端口）
        //    b. 定向端口洪水：集中在少数几个端口
        // 4. 数据包大小通常较小且一致（很多是最小的UDP包）
        return udpCount > 100 && 
               uniqueSources.size() > 10 && 
               ((avgPortPerSource > 5 && uniquePortCount > 10) || // 随机端口洪水
                (uniquePortCount < 5)) && // 定向端口洪水
               avgBytesPerPacket < 100; // 小包特征
    }
    
    private boolean isICMPFloodAttack(Map<String, List<PacketInfo>> timeWindowPackets, String targetIP) {
        int icmpCount = 0;
        int echoRequestCount = 0;
        Set<String> uniqueSources = new HashSet<>();
        long totalBytes = 0;
        
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                if (targetIP.equals(packet.getDestination()) && packet.getProtocol().equals("ICMP")) {
                    icmpCount++;
                    uniqueSources.add(packet.getSource());
                    totalBytes += packet.getLength();
                    
                    // 统计Echo Request包（最常见的ICMP洪水）
                    String info = packet.getInfo();
                    if (info != null && (info.contains("Echo (ping) request") || 
                                         info.contains("type 8") || 
                                         info.contains("request"))) {
                        echoRequestCount++;
                    }
                }
            }
        }
        
        double avgBytesPerPacket = icmpCount > 0 ? (double)totalBytes / icmpCount : 0;
        double echoRequestRatio = icmpCount > 0 ? (double)echoRequestCount / icmpCount : 0;
        
        // ICMP洪水特征：
        // 1. 大量ICMP数据包（>50）
        // 2. 主要是Echo Request（ping）包
        // 3. 来自多个不同源IP
        // 4. 数据包大小通常一致
        return icmpCount > 50 && 
               echoRequestRatio > 0.7 && 
               uniqueSources.size() > 15 &&
               avgBytesPerPacket < 150; // 标准ping包较小
    }
    
    /**
     * 检测反射放大攻击
     */
    private void detectReflectionAmplification(Map<String, List<PacketInfo>> timeWindowPackets) {
        // 检查是否启用了反射放大检测
        if (config != null && !config.isEnableReflectionDetection()) {
            return;
        }
        
        int dnsPacketThreshold = config != null ? config.getDnsPacketThreshold() : DEFAULT_DNS_PACKET_THRESHOLD;
        int dnsResponseSizeThreshold = config != null ? config.getDnsResponseSizeThreshold() : DEFAULT_DNS_RESPONSE_SIZE_THRESHOLD;
        // DNS反射攻击检测
        Map<String, Integer> dnsResponseCount = new HashMap<>();
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                if (packet.getProtocol().equals("DNS") && packet.getInfo() != null && 
                    packet.getInfo().contains("response")) {
                    String target = packet.getDestination();
                    dnsResponseCount.put(target, dnsResponseCount.getOrDefault(target, 0) + 1);
                    
                    // 检查DNS响应包大小
                    if (packet.getLength() > dnsResponseSizeThreshold) {
                        detectedThreats.add(new DetectedThreat(
                            "DNS反射放大攻击",
                            packet.getSource(),
                            target,
                            "拒绝服务类攻击",
                            String.format("检测到可能的DNS反射放大攻击：源IP %s, 目标IP %s, 响应大小 %d 字节",
                                        packet.getSource(), target, packet.getLength()),
                            System.currentTimeMillis(),
                            "高"
                        ));
                    }
                }
            }
        }
        
        // 检测大量DNS响应
        for (Map.Entry<String, Integer> entry : dnsResponseCount.entrySet()) {
            if (entry.getValue() > dnsPacketThreshold) {
                detectedThreats.add(new DetectedThreat(
                    "DNS流量异常",
                    "多个DNS服务器",
                    entry.getKey(),
                    "拒绝服务类攻击",
                    String.format("检测到针对 %s 的异常DNS流量：%d 个DNS响应包", 
                                entry.getKey(), entry.getValue()),
                    System.currentTimeMillis(),
                    "中"
                ));
            }
        }
    }
    
    /**
     * 检测注入类攻击 - 优化版，减少误报
     */
    private void detectInjectionAttacks(Map<String, List<PacketInfo>> timeWindowPackets) {
        // 检查是否启用了注入攻击检测
        if (config != null && !config.isEnableInjectionDetection()) {
            return;
        }
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            for (PacketInfo packet : packets) {
                // 主要检查HTTP流量中的注入攻击
                if (packet.getProtocol().contains("HTTP")) {
                    String info = packet.getInfo();
                    if (info != null && !info.isEmpty()) {
                        // SQL注入检测
                        if (containsSQLInjectionPatterns(info)) {
                            detectedThreats.add(new DetectedThreat(
                                "SQL注入攻击",
                                packet.getSource(),
                                packet.getDestination(),
                                "注入类攻击",
                                String.format("检测到来自 %s 的SQL注入攻击尝试", packet.getSource()),
                                System.currentTimeMillis(),
                                "高"
                            ));
                        }
                        
                        // XSS攻击检测
                        if (containsXSSPatterns(info)) {
                            detectedThreats.add(new DetectedThreat(
                                "XSS攻击",
                                packet.getSource(),
                                packet.getDestination(),
                                "注入类攻击",
                                String.format("检测到来自 %s 的XSS攻击尝试", packet.getSource()),
                                System.currentTimeMillis(),
                                "高"
                            ));
                        }
                        
                        // Web Shell攻击检测
                        if (containsWebShellPatterns(info)) {
                            detectedThreats.add(new DetectedThreat(
                                "Web Shell攻击",
                                packet.getSource(),
                                packet.getDestination(),
                                "恶意代码执行攻击",
                                String.format("检测到来自 %s 的Web Shell攻击尝试", packet.getSource()),
                                System.currentTimeMillis(),
                                "高"
                            ));
                        }
                        
                        // 命令注入攻击检测
                        if (containsCommandInjectionPatterns(info)) {
                            detectedThreats.add(new DetectedThreat(
                                "命令注入攻击",
                                packet.getSource(),
                                packet.getDestination(),
                                "注入类攻击",
                                String.format("检测到来自 %s 的命令注入攻击尝试", packet.getSource()),
                                System.currentTimeMillis(),
                                "高"
                            ));
                        }
                    }
                }
            }
        }
    }
    
    /**
     * 检测SQL注入模式 - 优化版，减少误报
     */
    private boolean containsSQLInjectionPatterns(String text) {
        // 仅在短文本中进行检测，避免在长HTML页面中误报
        if (text.length() > 1000) {
            return false;
        }
        
        // 使用更精确的正则表达式，考虑词边界和上下文
        String upperText = text.toUpperCase();
        
        // 高置信度的SQL注入模式
        String[] highConfidencePatterns = {
            "OR\\s+1=1", "UNION\\s+SELECT", "DROP\\s+TABLE", 
            "INSERT\\s+INTO", "DELETE\\s+FROM", "UPDATE\\s+SET", 
            "EXEC\\s*\\(", "XP_CMDSHELL", "WAITFOR\\s+DELAY", 
            "SLEEP\\s*\\(", "BENCHMARK\\s*\\("
        };
        
        // 中置信度的SQL注入模式（需要在URL参数或表单数据中出现）
        String[] mediumConfidencePatterns = {
            "AND\\s+1=1", ";DROP", "--", "#", "'OR", 
            "'=", "'AND", "'UNION", ";--"
        };
        
        // 检查高置信度模式
        for (String pattern : highConfidencePatterns) {
            if (Pattern.compile(pattern, Pattern.CASE_INSENSITIVE).matcher(upperText).find()) {
                return true;
            }
        }
        
        // 检查中置信度模式，但只在可能的参数上下文中
        boolean isInParameterContext = upperText.contains("=") || upperText.contains("&") || 
                                     upperText.contains("?") || upperText.contains("/") || 
                                     upperText.contains("$") || upperText.contains("%");
        
        if (isInParameterContext) {
            for (String pattern : mediumConfidencePatterns) {
                if (Pattern.compile(pattern, Pattern.CASE_INSENSITIVE).matcher(upperText).find()) {
                    return true;
                }
            }
        }
        
        return false;
    }
    
    /**
     * 检测XSS攻击模式 - 优化版，减少误报
     */
    private boolean containsXSSPatterns(String text) {
        // 仅在可能包含用户输入的位置检测XSS
        boolean isInUserInputContext = text.contains("=") || 
                                      text.contains("&") || 
                                      text.contains("?") || 
                                      text.contains("\"") || 
                                      text.contains("'");
        
        if (!isInUserInputContext) {
            return false;
        }
        
        // 高置信度的XSS模式（需要在用户输入上下文中）
        String[] highConfidencePatterns = {
            "<script", "javascript:", "onerror=", "onload=", "onclick=",
            "onmouseover=", "eval\\(", "document.cookie", "document.write",
            "iframe", "embed", "object", "link\\s+href", "meta\\s+http-equiv",
            "expression\\(", "setTimeout\\(", "setInterval\\("
        };
        
        String lowerText = text.toLowerCase();
        
        // 检查高置信度模式，同时考虑编码变体
        for (String pattern : highConfidencePatterns) {
            // 检查原始模式
            if (lowerText.contains(pattern)) {
                return true;
            }
            
            // 检查URL编码变体（简化版）
            String urlEncodedPattern = pattern.replace("<", "%3c").replace(">", "%3e")
                                           .replace(" ", "%20").replace("=", "%3d");
            if (lowerText.contains(urlEncodedPattern)) {
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * 检测Web Shell模式 - 优化版，减少误报
     */
    private boolean containsWebShellPatterns(String text) {
        // 仅在可能包含Web Shell的上下文中检测
        boolean isInWebShellContext = text.contains(".php") || 
                                    text.contains(".jsp") || 
                                    text.contains(".asp") || 
                                    text.contains(".aspx") ||
                                    text.contains("eval") ||
                                    text.contains("exec");
        
        if (!isInWebShellContext) {
            return false;
        }
        
        // 高置信度的Web Shell特征模式
        String[] highConfidencePatterns = {
            "eval\\(base64_decode", "system\\(", "exec\\(", "shell_exec\\(",
            "passthru\\(", "assert\\(", "`\\w+`", "\\$_POST\\[",
            "\\$_GET\\[", "\\$_REQUEST\\[", "\\$_COOKIE\\[", "fopen\\(",
            "file_get_contents\\(", "file_put_contents\\(", "fsockopen\\(",
            "preg_replace\\(.*\\/e", "create_function\\(", "pcntl_exec\\(",
            "exec\\s*\\(", "passthru\\s*\\(", "assert\\s*\\(", "\\$_\\w+\\[" 
        };
        
        // 检查高置信度模式
        for (String pattern : highConfidencePatterns) {
            if (Pattern.compile(pattern, Pattern.CASE_INSENSITIVE).matcher(text).find()) {
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * 检测命令注入模式 - 优化版，减少误报
     */
    private boolean containsCommandInjectionPatterns(String text) {
        // 命令注入需要在适当的上下文中检测
        boolean isInCommandContext = text.contains("=") || text.contains("?") || 
                                    text.contains("/") || text.contains("|");
        
        if (!isInCommandContext) {
            return false;
        }
        
        // 使用更精确的正则表达式，考虑词边界和上下文
        String[] highConfidencePatterns = {
            "\\|\\s*(cat|ls|whoami|id|pwd|ps|netstat|nslookup|ping)", 
            "&&\\s*(cat|ls|whoami|id|pwd|ps|netstat|nslookup|ping)", 
            "\\;\\s*(cat|ls|whoami|id|pwd|ps|netstat|nslookup|ping)", 
            "`\\s*(cat|ls|whoami|id|pwd|ps|netstat|nslookup|ping)\\s*`", 
            "cat\\s+/etc/passwd", 
            "cmd\\s+/c\\s+", 
            "bash\\s+-c\\s+", 
            "powershell\\s+",
            "wget\\s+http",
            "curl\\s+http"
        };
        
        for (String pattern : highConfidencePatterns) {
            if (Pattern.compile(pattern, Pattern.CASE_INSENSITIVE).matcher(text).find()) {
                return true;
            }
        }
        
        return false;
    }
    
    /**
     * 检测数据窃取攻击 - 优化版，减少误报
     */
    private void detectDataTheftAttacks(Map<String, List<PacketInfo>> timeWindowPackets) {
        // 检查是否启用了数据窃取检测
        if (config != null && !config.isEnableDataTheftDetection()) {
            return;
        }
        
        int largePacketSizeThreshold = config != null ? config.getLargePacketSizeThreshold() : DEFAULT_LARGE_PACKET_SIZE_THRESHOLD;
        int dataTransferThreshold = config != null ? config.getDataTransferThreshold() : DEFAULT_DATA_TRANSFER_THRESHOLD;
        for (List<PacketInfo> packets : timeWindowPackets.values()) {
            // 检测大流量数据传输（可能的数据泄露）
            Map<String, Long> dataTransferBySource = packets.stream()
                .filter(p -> p.getLength() > largePacketSizeThreshold)
                .collect(Collectors.groupingBy(PacketInfo::getSource, Collectors.summingLong(PacketInfo::getLength)));
            
            for (Map.Entry<String, Long> dataEntry : dataTransferBySource.entrySet()) {
                String sourceIP = dataEntry.getKey();
                long totalBytes = dataEntry.getValue();
                
                // 检查是否为可能的数据泄露
                // 1. 数据量必须足够大
                // 2. 不能是已知的合法服务（如CDN、文件共享服务、视频流等）
                boolean isPotentialDataLeak = totalBytes > dataTransferThreshold && 
                                             !isKnownDataTransferService(sourceIP, packets);
                
                if (isPotentialDataLeak) {
                    detectedThreats.add(new DetectedThreat(
                        "可疑数据传输",
                        sourceIP,
                        "外部服务器",
                        "数据窃取/恶意控制类攻击",
                        String.format("检测到来自 %s 的大规模数据传输：总传输量 %d 字节，需要进一步分析", 
                                    sourceIP, totalBytes),
                        System.currentTimeMillis(),
                        "中"
                    ));
                }
            }
            
            // 改进的勒索软件检测 - 不再简单地将加密流量标记为勒索软件
            // 而是基于多维度特征来判断可能的异常加密流量
            detectPotentialRansomware(packets);
        }
    }
    
    /**
     * 判断是否为已知的数据传输服务（减少误报）
     */
    private boolean isKnownDataTransferService(String sourceIP, List<PacketInfo> packets) {
        // 检查目标协议是否为常见的大数据传输协议
        for (PacketInfo packet : packets) {
            if (packet.getSource().equals(sourceIP)) {
                String protocol = packet.getProtocol().toLowerCase();
                String info = packet.getInfo() != null ? packet.getInfo().toLowerCase() : "";
                
                // 常见的数据传输场景
                if (protocol.contains("http") && (info.contains("download") || info.contains("get ") || 
                                               info.contains("range "))) {
                    return true;
                }
                
                // 视频流服务
                if ((info.contains("video/") || info.contains("stream") || info.contains("mpeg") || 
                    info.contains("h264") || info.contains("flv") || info.contains("webm") ||
                    info.contains("mp4")) && protocol.contains("http")) {
                    return true;
                }
                
                // 已知的CDN或文件服务域名模式
                String destination = packet.getDestination() != null ? packet.getDestination().toLowerCase() : "";
                if (destination.contains("cdn") || destination.contains("cloudflare") || 
                    destination.contains("akamai") || destination.contains("amazonaws") ||
                    destination.contains("googleapis") || destination.contains("microsoft") ||
                    destination.contains("dropbox") || destination.contains("onedrive") ||
                    destination.contains("box.com") || destination.contains("sharepoint")) {
                    return true;
                }
            }
        }
        
        return false;
    }
    
    /**
     * 检测潜在的勒索软件活动（基于多维度特征）
     */
    private void detectPotentialRansomware(List<PacketInfo> packets) {
        // 检查是否启用了勒索软件检测
        if (config != null && !config.isEnableRansomwareDetection()) {
            return;
        }
        
        int encryptedPacketThreshold = config != null ? config.getEncryptedPacketThreshold() : DEFAULT_ENCRYPTED_PACKET_THRESHOLD;
        // 收集加密流量统计信息
        Map<String, EncryptedTrafficStats> encryptedStats = new HashMap<>();
        
        for (PacketInfo packet : packets) {
            if (packet.getProtocol().contains("TLS") || packet.getProtocol().contains("SSL")) {
                String source = packet.getSource();
                EncryptedTrafficStats stats = encryptedStats.computeIfAbsent(source, 
                                         k -> new EncryptedTrafficStats(source));
                
                stats.addPacket(packet);
            }
        }
        
        // 分析加密流量特征以检测可能的勒索软件
        for (EncryptedTrafficStats stats : encryptedStats.values()) {
            // 勒索软件特征：
            // 1. 异常的大量加密流量
            // 2. 流量模式的突变（突然开始大量加密通信）
            // 3. 与已知的可疑IP或域名通信
            // 4. 小数据包的频繁加密传输
            
            if (stats.packetCount > encryptedPacketThreshold) {
                // 计算小数据包比例
                double smallPacketRatio = (double)stats.smallPacketCount / stats.packetCount;
                
                // 计算平均数据包大小
                double avgPacketSize = stats.totalBytes / (double)stats.packetCount;
                
                // 综合评分（简化示例）
                int suspicionScore = 0;
                
                // 高频率小数据包传输（典型的勒索软件特征）
                if (smallPacketRatio > 0.7 && avgPacketSize < 500) {
                    suspicionScore += 3;
                }
                
                // 大量加密流量
                if (stats.packetCount > 50) {
                    suspicionScore += 2;
                }
                
                // 与可疑域名通信
                if (stats.hasSuspiciousDestination()) {
                    suspicionScore += 3;
                }
                
                // 只有综合得分足够高才判定为可疑
                if (suspicionScore >= 5) {
                    detectedThreats.add(new DetectedThreat(
                        "可疑加密通信模式",
                        stats.sourceIP,
                        "未知服务器",
                        "数据窃取/恶意控制类攻击",
                        String.format("检测到来自 %s 的可疑加密通信模式：%d 个加密数据包，平均大小 %.2f 字节", 
                                    stats.sourceIP, stats.packetCount, avgPacketSize),
                        System.currentTimeMillis(),
                        "中"
                    ));
                }
            }
        }
    }
    
    /**
     * 加密流量统计辅助类
     */
    private static class EncryptedTrafficStats {
        String sourceIP;
        int packetCount = 0;
        int smallPacketCount = 0; // 小于200字节的数据包
        long totalBytes = 0;
        Set<String> destinations = new HashSet<>();
        
        public EncryptedTrafficStats(String sourceIP) {
            this.sourceIP = sourceIP;
        }
        
        public void addPacket(PacketInfo packet) {
            packetCount++;
            totalBytes += packet.getLength();
            
            if (packet.getLength() < 200) {
                smallPacketCount++;
            }
            
            if (packet.getDestination() != null) {
                destinations.add(packet.getDestination());
            }
        }
        
        public boolean hasSuspiciousDestination() {
            // 检查是否有可疑目的地
            for (String dest : destinations) {
                // 简化的可疑域名模式检测，修正正则表达式中的转义字符
                if (dest.matches(".*\\.(ru|cn|su|pw|cc)\\.*$") || 
                    dest.contains(".onion") ||
                    dest.matches(".*[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}:[0-9]+$") ||
                    dest.length() > 30 && containsRandomPatterns(dest)) {
                    return true;
                }
            }
            return false;
        }
        
        private boolean containsRandomPatterns(String text) {
            // 简单的随机字符模式检测
            // 这里只是示例，可以根据需要扩展
            return text.matches(".*[a-z]{5}[0-9]{3}.*") || 
                   text.matches(".*[0-9]{8,}.*") ||
                   text.matches(".*[a-zA-Z0-9]{15,}.*");
        }
    }
    
    /**
     * 提取目标端口
     */
    private int extractDestinationPort(PacketInfo packet) {
        try {
            String destination = packet.getDestination();
            if (destination != null && destination.contains(":")) {
                String[] parts = destination.split(":");
                if (parts.length >= 2) {
                    return Integer.parseInt(parts[1]);
                }
            }
        } catch (NumberFormatException e) {
            // 忽略端口号解析错误
        }
        return -1;
    }
    
    /**
     * 检测到的威胁信息
     */
    public static class DetectedThreat {
        private String threatType;
        private String sourceIP;
        private String targetIP;
        private String attackCategory;
        private String description;
        private long timestamp;
        private String severity;
        
        public DetectedThreat(String threatType, String sourceIP, String targetIP, String attackCategory, 
                            String description, long timestamp, String severity) {
            this.threatType = threatType;
            this.sourceIP = sourceIP;
            this.targetIP = targetIP;
            this.attackCategory = attackCategory;
            this.description = description;
            this.timestamp = timestamp;
            this.severity = severity;
        }
        
        // Getters and setters
        public String getThreatType() {
            return threatType;
        }
        
        public void setThreatType(String threatType) {
            this.threatType = threatType;
        }
        
        public String getSourceIP() {
            return sourceIP;
        }
        
        public void setSourceIP(String sourceIP) {
            this.sourceIP = sourceIP;
        }
        
        public String getTargetIP() {
            return targetIP;
        }
        
        public void setTargetIP(String targetIP) {
            this.targetIP = targetIP;
        }
        
        public String getAttackCategory() {
            return attackCategory;
        }
        
        public void setAttackCategory(String attackCategory) {
            this.attackCategory = attackCategory;
        }
        
        public String getDescription() {
            return description;
        }
        
        public void setDescription(String description) {
            this.description = description;
        }
        
        public long getTimestamp() {
            return timestamp;
        }
        
        public void setTimestamp(long timestamp) {
            this.timestamp = timestamp;
        }
        
        public String getSeverity() {
            return severity;
        }
        
        public void setSeverity(String severity) {
            this.severity = severity;
        }
    }
    
    /**
     * 集成高级检测引擎的结果
     */
    private void integrateAdvancedDetectionResults(List<PacketInfo> packets) {
        if (advancedDetectionEngine != null) {
            try {
                List<ThreatDetectionEngine.DetectionResult> detectionResults = advancedDetectionEngine.processPackets(packets);
                List<DetectedThreat> advancedResults = convertDetectionResultsToThreats(detectionResults);
                
                // 合并结果，避免重复
                Map<String, DetectedThreat> uniqueThreats = new HashMap<>();
                
                // 先添加传统方法的检测结果
                for (DetectedThreat threat : detectedThreats) {
                    String key = threat.getSourceIP() + ":" + threat.getTargetIP() + ":" + threat.getThreatType();
                    uniqueThreats.put(key, threat);
                }
                
                // 再添加高级引擎的结果，优先使用高级引擎的结果（通常更准确）
                for (DetectedThreat threat : advancedResults) {
                    String key = threat.getSourceIP() + ":" + threat.getTargetIP() + ":" + threat.getThreatType();
                    uniqueThreats.put(key, threat);
                }
                
                // 更新检测结果列表
                detectedThreats.clear();
                detectedThreats.addAll(uniqueThreats.values());
                
            } catch (Exception e) {
                logger.severe("集成高级检测结果失败: " + e.getMessage());
            }
        }
    }
    
    /**
     * 仅使用高级检测引擎
     */
    private void useAdvancedDetectionOnly(List<PacketInfo> packets) {
        if (advancedDetectionEngine != null) {
            try {
                List<ThreatDetectionEngine.DetectionResult> detectionResults = advancedDetectionEngine.processPackets(packets);
                List<DetectedThreat> advancedResults = convertDetectionResultsToThreats(detectionResults);
                detectedThreats.addAll(advancedResults);
            } catch (Exception e) {
                logger.severe("使用高级检测引擎失败: " + e.getMessage());
                // 降级到传统方法
                logger.info("降级到传统检测方法");
                Map<String, List<PacketInfo>> timeWindowPackets = groupPacketsByTimeWindow(packets);
                detectPortScans(timeWindowPackets);
                detectBruteForceAttacks(timeWindowPackets);
                detectDDoSAttacks(timeWindowPackets);
                detectReflectionAmplification(timeWindowPackets);
                detectInjectionAttacks(timeWindowPackets);
                detectDataTheftAttacks(timeWindowPackets);
            }
        }
    }
    
    /**
     * 设置是否启用高级检测
     */
    public void setAdvancedDetectionEnabled(boolean enabled) {
        this.useAdvancedDetection = enabled;
        
        if (config != null) {
            config.setUseAdvancedDetection(enabled);
            configManager.saveConfig(config);
        }
        
        if (enabled && advancedDetectionEngine == null) {
            try {
                advancedDetectionEngine = new ThreatDetectionEngine(true, true, config);
                logger.info("高级威胁检测引擎初始化成功");
            } catch (Exception e) {
                logger.severe("高级威胁检测引擎初始化失败: " + e.getMessage());
                this.useAdvancedDetection = false;
            }
        }
        
        logger.info("高级检测已" + (enabled ? "启用" : "禁用"));
    }
    
    /**
     * 启用或禁用混合模式
     */
    public void setHybridMode(boolean enabled) {
        this.hybridMode = enabled;
        
        if (config != null) {
            config.setHybridMode(enabled);
            configManager.saveConfig(config);
        }
        
        logger.info("混合模式已" + (enabled ? "启用" : "禁用"));
    }
    
    /**
     * 关闭威胁预测器和相关资源
     */
    public void shutdown() {
        if (advancedDetectionEngine != null) {
            advancedDetectionEngine.shutdown();
        }
        statisticsMap.clear();
        detectedThreats.clear();
        logger.info("网络威胁预测器已关闭");
    }
    
    /**
     * 攻击统计信息
     */
    private static class AttackStatistics {
        private int packetCount = 0;
        private long totalBytes;
        private long startTime;
        private long endTime;
        
        public void update(PacketInfo packet) {
            packetCount++;
            totalBytes += packet.getLength();
            long timestamp = packet.getTimestamp();
            
            if (startTime == 0 || timestamp < startTime) {
                startTime = timestamp;
            }
            if (timestamp > endTime) {
                endTime = timestamp;
            }
        }
        
        /**
         * 获取统计信息摘要
         */
        public String getSummary() {
            long duration = (endTime - startTime) / 1000; // 转换为秒
            double packetsPerSecond = duration > 0 ? (double) packetCount / duration : 0;
            double bytesPerSecond = duration > 0 ? (double) totalBytes / duration : 0;
            
            return String.format("数据包数: %d, 总字节数: %d, 持续时间: %d秒, 平均速率: %.1f 包/秒, %.1f 字节/秒", 
                packetCount, totalBytes, duration, packetsPerSecond, bytesPerSecond);
        }
        
        /**
         * 获取数据包数量
         */
        public int getPacketCount() {
            return packetCount;
        }
        
        /**
         * 获取总字节数
         */
        public long getTotalBytes() {
            return totalBytes;
        }
        
        /**
         * 获取持续时间（毫秒）
         */
        public long getDuration() {
            return endTime - startTime;
        }
        
        /**
         * 更新统计信息
         */
        public void updateStatistics(List<PacketInfo> packets) {
            for (PacketInfo packet : packets) {
                update(packet);
            }
        }
    }
    
    /**
     * 设置机器学习分类器类型
     */
    public void setMLClassifierType(String classifierType) {
        if (config != null) {
            config.setMlClassifierType(classifierType);
            configManager.saveConfig(config);
        }
        logger.info("设置机器学习分类器类型: " + classifierType);
    }
    
    /**
     * 添加自定义规则
     */
    public boolean addCustomRule(String ruleName, String rulePattern, String severity) {
        if (config != null) {
            RuleConfiguration.CustomRule rule = new RuleConfiguration.CustomRule(ruleName, rulePattern, severity);
            config.addCustomRule(rule);
            configManager.saveConfig(config);
            logger.info("添加自定义规则: " + ruleName + ", 模式: " + rulePattern + ", 严重程度: " + severity);
            return true;
        }
        return false;
    }
    
    /**
     * 获取当前配置
     */
    public RuleConfiguration getConfiguration() {
        return config;
    }
    
    /**
     * 更新配置
     */
    public void updateConfiguration(RuleConfiguration newConfig) {
        this.config = newConfig;
        this.useAdvancedDetection = newConfig.isUseAdvancedDetection();
        this.hybridMode = newConfig.isHybridMode();
        configManager.saveConfig(newConfig);
        
        // 更新高级检测引擎的配置
        if (advancedDetectionEngine != null) {
            advancedDetectionEngine.updateConfig(newConfig);
        }
        
        logger.info("配置已更新并保存");
    }
    
    /**
     * 将DetectionResult转换为DetectedThreat
     */
    private List<DetectedThreat> convertDetectionResultsToThreats(List<ThreatDetectionEngine.DetectionResult> detectionResults) {
        List<DetectedThreat> threats = new ArrayList<>();
        
        for (ThreatDetectionEngine.DetectionResult result : detectionResults) {
            if (result.isThreat()) {
                PacketInfo packet = result.getPacket();
                String threatType = result.getCombinedThreatType();
                String severity = determineSeverity(result);
                String description = generateThreatDescription(result);
                
                DetectedThreat threat = new DetectedThreat(
                    threatType,
                    packet.getSource(),
                    packet.getDestination(),
                    getAttackCategory(threatType),
                    description,
                    packet.getTimestamp(),
                    severity
                );
                threats.add(threat);
            }
        }
        
        return threats;
    }
    
    /**
     * 根据检测结果确定威胁严重程度
     */
    private String determineSeverity(ThreatDetectionEngine.DetectionResult result) {
        // 如果有规则警报，使用规则警报的严重程度
        if (!result.getRuleAlerts().isEmpty()) {
            for (RuleEngineThreatDetector.RuleThreatAlert alert : result.getRuleAlerts()) {
                if (alert.getSeverity() != null) {
                    return alert.getSeverity();
                }
            }
        }
        
        // 根据置信度确定严重程度
        double confidence = result.getCombinedConfidence();
        if (confidence >= 0.8) return "高";
        if (confidence >= 0.5) return "中";
        return "低";
    }
    
    /**
     * 生成威胁描述
     */
    private String generateThreatDescription(ThreatDetectionEngine.DetectionResult result) {
        StringBuilder description = new StringBuilder();
        
        if (!result.getRuleAlerts().isEmpty()) {
            description.append("规则引擎检测到: ");
            for (int i = 0; i < result.getRuleAlerts().size(); i++) {
                if (i > 0) description.append(", ");
                description.append(result.getRuleAlerts().get(i).getAlertType());
            }
        }
        
        if (result.getMlPrediction() != null && result.getMlPrediction().isThreat()) {
            if (description.length() > 0) description.append("; ");
            description.append("机器学习预测: ").append(result.getMlPrediction().getThreatType());
        }
        
        if (description.length() == 0) {
            description.append("检测到威胁: ").append(result.getCombinedThreatType());
        }
        
        description.append(" (置信度: ").append(String.format("%.1f%%", result.getCombinedConfidence() * 100)).append(")");
        
        return description.toString();
    }
    
    /**
     * 根据威胁类型确定攻击类别
     */
    private String getAttackCategory(String threatType) {
        if (threatType == null) return "未知";
        
        if (threatType.contains("SQL") || threatType.contains("INJECTION") || threatType.equals("injection")) {
            return "注入攻击";
        } else if (threatType.contains("PORT") || threatType.equals("port_scan")) {
            return "端口扫描";
        } else if (threatType.contains("BRUTE_FORCE") || threatType.equals("brute_force")) {
            return "暴力破解";
        } else if (threatType.contains("DDoS") || threatType.equals("ddos")) {
            return "DDoS攻击";
        } else if (threatType.contains("DATA") || threatType.equals("data_theft")) {
            return "数据窃取";
        } else if (threatType.contains("REFLECTION") || threatType.equals("reflection")) {
            return "反射放大攻击";
        } else {
            return "其他攻击";
        }
    }
    
    /**
     * 获取攻击统计信息
     */
    public Map<String, String> getAttackStatistics() {
        Map<String, String> stats = new HashMap<>();
        
        for (Map.Entry<String, AttackStatistics> entry : statisticsMap.entrySet()) {
            String sourceIP = entry.getKey();
            AttackStatistics attackStats = entry.getValue();
            
            stats.put(sourceIP, attackStats.getSummary());
        }
        
        return stats;
    }
    

}