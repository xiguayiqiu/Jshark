package com.Jshark;

/**
 * DDoS检测配置类
 * 包含各种DDoS攻击类型的检测阈值和参数
 */
public class DDoSConfig {
    
    // 基础检测阈值
    private int ddosThreshold = 150;           // DDoS攻击基础阈值
    private long timeWindowMs = 60000;          // 时间窗口（毫秒）
    
    // SYN Flood检测参数
    private int synFloodThreshold = 100;        // SYN包数量阈值
    private double synAckRatioThreshold = 0.05; // SYN/ACK比例阈值
    private int synFloodMinSources = 10;       // 最小源IP数量
    
    // UDP Flood检测参数
    private int udpFloodThreshold = 100;       // UDP包数量阈值
    private int udpFloodMinSources = 15;       // 最小源IP数量
    private int udpFloodMaxPorts = 100;        // 最大端口数量
    
    // ICMP Flood检测参数
    private int icmpFloodThreshold = 50;       // ICMP包数量阈值
    private int icmpFloodMinSources = 20;     // 最小源IP数量
    private int icmpFloodMaxPacketsPerSource = 10; // 每个源最大包数
    
    // HTTP Flood检测参数
    private int httpFloodThreshold = 200;      // HTTP请求阈值
    private int httpFloodMinSources = 25;       // 最小源IP数量
    private int httpFloodMaxRequestsPerSource = 50; // 每个源最大请求数
    
    // Slow Loris检测参数
    private int slowLorisThreshold = 50;       // 慢速连接阈值
    private int slowLorisMinSources = 5;       // 最小源IP数量
    private int slowLorisKeepAliveTimeout = 30000; // Keep-Alive超时时间
    
    // DNS放大攻击检测参数
    private int dnsAmplificationThreshold = 30; // DNS响应包阈值
    private int dnsResponseSizeThreshold = 2000; // DNS响应大小阈值
    
    // NTP放大攻击检测参数
    private int ntpAmplificationThreshold = 20; // NTP响应包阈值
    private int ntpResponseSizeThreshold = 400;  // NTP响应大小阈值
    
    // Memcached放大攻击检测参数
    private int memcachedAmplificationThreshold = 10; // Memcached响应包阈值
    private int memcachedResponseSizeThreshold = 10000; // Memcached响应大小阈值
    
    // 应用层攻击检测参数
    private int appLayerThreshold = 100;       // 应用层攻击阈值
    private int appLayerMinSources = 15;       // 最小源IP数量
    private double applicationLayerSqlInjectionThreshold = 0.1;    // SQL注入攻击阈值
    private double applicationLayerXssThreshold = 0.1;             // XSS攻击阈值
    private double applicationLayerPathTraversalThreshold = 0.05;  // 路径遍历攻击阈值
    private double applicationLayerSuspiciousUserAgentThreshold = 0.2; // 可疑User-Agent阈值
    private double applicationLayerAbnormalPatternThreshold = 0.15; // 异常请求模式阈值
    
    // 反射放大攻击检测参数
    private double reflectionAmplificationMinFactor = 10.0;        // 最小放大因子
    private int reflectionAmplificationMinReflectors = 5;          // 最小反射器数量
    private int reflectionAmplificationMinVictims = 3;            // 最小受害者数量
    
    // Slow Loris检测参数
    private int slowLorisMinConnections = 100;                     // 最小连接数
    private int slowLorisMinConnectionDuration = 30;                // 最小连接持续时间（秒）
    private int slowLorisMinRequestInterval = 5000;                // 最小请求间隔（毫秒）
    
    // 检测开关
    private boolean enableSYNFloodDetection = true;
    private boolean enableUDPFloodDetection = true;
    private boolean enableICMPFloodDetection = true;
    private boolean enableHTTPFloodDetection = true;
    private boolean enableSlowLorisDetection = true;
    private boolean enableDNSAmplificationDetection = true;
    private boolean enableNTPAmplificationDetection = true;
    private boolean enableMemcachedAmplificationDetection = true;
    private boolean enableApplicationLayerDetection = true;
    private boolean enableReflectionAmplificationDetection = true;
    
    // 默认构造函数
    public DDoSConfig() {}
    
    // 从配置创建DDoSConfig（暂时注释掉RuleConfiguration相关代码）
    // public DDoSConfig(RuleConfiguration ruleConfig) {
    //     if (ruleConfig != null) {
    //         this.ddosThreshold = ruleConfig.getDdosThreshold();
    //         this.timeWindowMs = ruleConfig.getTimeWindowMs();
    //         this.dnsResponseSizeThreshold = ruleConfig.getDnsResponseSizeThreshold();
    //     }
    // }
    
    // Getters and Setters
    public int getDdosThreshold() { return ddosThreshold; }
    public void setDdosThreshold(int ddosThreshold) { this.ddosThreshold = ddosThreshold; }
    
    public long getTimeWindowMs() { return timeWindowMs; }
    public void setTimeWindowMs(long timeWindowMs) { this.timeWindowMs = timeWindowMs; }
    
    public int getSynFloodThreshold() { return synFloodThreshold; }
    public void setSynFloodThreshold(int synFloodThreshold) { this.synFloodThreshold = synFloodThreshold; }
    
    public double getSynAckRatioThreshold() { return synAckRatioThreshold; }
    public void setSynAckRatioThreshold(double synAckRatioThreshold) { this.synAckRatioThreshold = synAckRatioThreshold; }
    
    public int getSynFloodMinSources() { return synFloodMinSources; }
    public void setSynFloodMinSources(int synFloodMinSources) { this.synFloodMinSources = synFloodMinSources; }
    
    public int getUdpFloodThreshold() { return udpFloodThreshold; }
    public void setUdpFloodThreshold(int udpFloodThreshold) { this.udpFloodThreshold = udpFloodThreshold; }
    
    public int getUdpFloodMinSources() { return udpFloodMinSources; }
    public void setUdpFloodMinSources(int udpFloodMinSources) { this.udpFloodMinSources = udpFloodMinSources; }
    
    public int getUdpFloodMaxPorts() { return udpFloodMaxPorts; }
    public void setUdpFloodMaxPorts(int udpFloodMaxPorts) { this.udpFloodMaxPorts = udpFloodMaxPorts; }
    
    public int getIcmpFloodThreshold() { return icmpFloodThreshold; }
    public void setIcmpFloodThreshold(int icmpFloodThreshold) { this.icmpFloodThreshold = icmpFloodThreshold; }
    
    public int getIcmpFloodMinSources() { return icmpFloodMinSources; }
    public void setIcmpFloodMinSources(int icmpFloodMinSources) { this.icmpFloodMinSources = icmpFloodMinSources; }
    
    public int getIcmpFloodMaxPacketsPerSource() { return icmpFloodMaxPacketsPerSource; }
    public void setIcmpFloodMaxPacketsPerSource(int maxPackets) { this.icmpFloodMaxPacketsPerSource = maxPackets; }
    
    public int getHttpFloodThreshold() { return httpFloodThreshold; }
    public void setHttpFloodThreshold(int httpFloodThreshold) { this.httpFloodThreshold = httpFloodThreshold; }
    
    public int getHttpFloodMinSources() { return httpFloodMinSources; }
    public void setHttpFloodMinSources(int httpFloodMinSources) { this.httpFloodMinSources = httpFloodMinSources; }
    
    public int getHttpFloodMaxRequestsPerSource() { return httpFloodMaxRequestsPerSource; }
    public void setHttpFloodMaxRequestsPerSource(int httpFloodMaxRequestsPerSource) { this.httpFloodMaxRequestsPerSource = httpFloodMaxRequestsPerSource; }
    
    public int getSlowLorisThreshold() { return slowLorisThreshold; }
    public void setSlowLorisThreshold(int slowLorisThreshold) { this.slowLorisThreshold = slowLorisThreshold; }
    
    public int getSlowLorisMinSources() { return slowLorisMinSources; }
    public void setSlowLorisMinSources(int slowLorisMinSources) { this.slowLorisMinSources = slowLorisMinSources; }
    
    public int getSlowLorisKeepAliveTimeout() { return slowLorisKeepAliveTimeout; }
    public void setSlowLorisKeepAliveTimeout(int slowLorisKeepAliveTimeout) { this.slowLorisKeepAliveTimeout = slowLorisKeepAliveTimeout; }
    
    public int getDnsAmplificationThreshold() { return dnsAmplificationThreshold; }
    public void setDnsAmplificationThreshold(int dnsAmplificationThreshold) { this.dnsAmplificationThreshold = dnsAmplificationThreshold; }
    
    public int getDnsResponseSizeThreshold() { return dnsResponseSizeThreshold; }
    public void setDnsResponseSizeThreshold(int dnsResponseSizeThreshold) { this.dnsResponseSizeThreshold = dnsResponseSizeThreshold; }
    
    public int getNtpAmplificationThreshold() { return ntpAmplificationThreshold; }
    public void setNtpAmplificationThreshold(int ntpAmplificationThreshold) { this.ntpAmplificationThreshold = ntpAmplificationThreshold; }
    
    public int getNtpResponseSizeThreshold() { return ntpResponseSizeThreshold; }
    public void setNtpResponseSizeThreshold(int ntpResponseSizeThreshold) { this.ntpResponseSizeThreshold = ntpResponseSizeThreshold; }
    
    public int getMemcachedAmplificationThreshold() { return memcachedAmplificationThreshold; }
    public void setMemcachedAmplificationThreshold(int memcachedAmplificationThreshold) { this.memcachedAmplificationThreshold = memcachedAmplificationThreshold; }
    
    public int getMemcachedResponseSizeThreshold() { return memcachedResponseSizeThreshold; }
    public void setMemcachedResponseSizeThreshold(int memcachedResponseSizeThreshold) { this.memcachedResponseSizeThreshold = memcachedResponseSizeThreshold; }
    
    public int getAppLayerThreshold() { return appLayerThreshold; }
    public void setAppLayerThreshold(int appLayerThreshold) { this.appLayerThreshold = appLayerThreshold; }
    
    public int getAppLayerMinSources() { return appLayerMinSources; }
    public void setAppLayerMinSources(int appLayerMinSources) { this.appLayerMinSources = appLayerMinSources; }
    
    public double getApplicationLayerSqlInjectionThreshold() { return applicationLayerSqlInjectionThreshold; }
    public void setApplicationLayerSqlInjectionThreshold(double threshold) { this.applicationLayerSqlInjectionThreshold = threshold; }
    
    public double getApplicationLayerXssThreshold() { return applicationLayerXssThreshold; }
    public void setApplicationLayerXssThreshold(double threshold) { this.applicationLayerXssThreshold = threshold; }
    
    public double getApplicationLayerPathTraversalThreshold() { return applicationLayerPathTraversalThreshold; }
    public void setApplicationLayerPathTraversalThreshold(double threshold) { this.applicationLayerPathTraversalThreshold = threshold; }
    
    public double getApplicationLayerSuspiciousUserAgentThreshold() { return applicationLayerSuspiciousUserAgentThreshold; }
    public void setApplicationLayerSuspiciousUserAgentThreshold(double threshold) { this.applicationLayerSuspiciousUserAgentThreshold = threshold; }
    
    public double getApplicationLayerAbnormalPatternThreshold() { return applicationLayerAbnormalPatternThreshold; }
    public void setApplicationLayerAbnormalPatternThreshold(double threshold) { this.applicationLayerAbnormalPatternThreshold = threshold; }
    
    public boolean isEnableSYNFloodDetection() { return enableSYNFloodDetection; }
    public void setEnableSYNFloodDetection(boolean enableSYNFloodDetection) { this.enableSYNFloodDetection = enableSYNFloodDetection; }
    
    public boolean isEnableUDPFloodDetection() { return enableUDPFloodDetection; }
    public void setEnableUDPFloodDetection(boolean enableUDPFloodDetection) { this.enableUDPFloodDetection = enableUDPFloodDetection; }
    
    public boolean isEnableICMPFloodDetection() { return enableICMPFloodDetection; }
    public void setEnableICMPFloodDetection(boolean enableICMPFloodDetection) { this.enableICMPFloodDetection = enableICMPFloodDetection; }
    
    public boolean isEnableHTTPFloodDetection() { return enableHTTPFloodDetection; }
    public void setEnableHTTPFloodDetection(boolean enableHTTPFloodDetection) { this.enableHTTPFloodDetection = enableHTTPFloodDetection; }
    
    public boolean isEnableSlowLorisDetection() { return enableSlowLorisDetection; }
    public void setEnableSlowLorisDetection(boolean enableSlowLorisDetection) { this.enableSlowLorisDetection = enableSlowLorisDetection; }
    
    public boolean isEnableDNSAmplificationDetection() { return enableDNSAmplificationDetection; }
    public void setEnableDNSAmplificationDetection(boolean enableDNSAmplificationDetection) { this.enableDNSAmplificationDetection = enableDNSAmplificationDetection; }
    
    public boolean isEnableNTPAmplificationDetection() { return enableNTPAmplificationDetection; }
    public void setEnableNTPAmplificationDetection(boolean enableNTPAmplificationDetection) { this.enableNTPAmplificationDetection = enableNTPAmplificationDetection; }
    
    public boolean isEnableMemcachedAmplificationDetection() { return enableMemcachedAmplificationDetection; }
    public void setEnableMemcachedAmplificationDetection(boolean enableMemcachedAmplificationDetection) { this.enableMemcachedAmplificationDetection = enableMemcachedAmplificationDetection; }
    
    public boolean isEnableApplicationLayerDetection() { return enableApplicationLayerDetection; }
    public void setEnableApplicationLayerDetection(boolean enableApplicationLayerDetection) { this.enableApplicationLayerDetection = enableApplicationLayerDetection; }
    
    public boolean isEnableReflectionAmplificationDetection() { return enableReflectionAmplificationDetection; }
    public void setEnableReflectionAmplificationDetection(boolean enableReflectionAmplificationDetection) { this.enableReflectionAmplificationDetection = enableReflectionAmplificationDetection; }
    
    public double getReflectionAmplificationMinFactor() { return reflectionAmplificationMinFactor; }
    public void setReflectionAmplificationMinFactor(double factor) { this.reflectionAmplificationMinFactor = factor; }
    
    public int getReflectionAmplificationMinReflectors() { return reflectionAmplificationMinReflectors; }
    public void setReflectionAmplificationMinReflectors(int reflectors) { this.reflectionAmplificationMinReflectors = reflectors; }
    
    public int getReflectionAmplificationMinVictims() { return reflectionAmplificationMinVictims; }
    public void setReflectionAmplificationMinVictims(int victims) { this.reflectionAmplificationMinVictims = victims; }
    
    public int getSlowLorisMinConnections() { return slowLorisMinConnections; }
    public void setSlowLorisMinConnections(int connections) { this.slowLorisMinConnections = connections; }
    
    public int getSlowLorisMinConnectionDuration() { return slowLorisMinConnectionDuration; }
    public void setSlowLorisMinConnectionDuration(int duration) { this.slowLorisMinConnectionDuration = duration; }
    
    public int getSlowLorisMinRequestInterval() { return slowLorisMinRequestInterval; }
    public void setSlowLorisMinRequestInterval(int interval) { this.slowLorisMinRequestInterval = interval; }
}