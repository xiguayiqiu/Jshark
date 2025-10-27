package com.Jshark;

import java.util.UUID;

public class PacketInfo {
    private int number;
    private long timestamp;
    private String timeStr;
    private String source;
    private String destination;
    private String protocol;
    private int length;
    private String info;
    private String details;
    private byte[] rawData;
    
    // TCP标志位字段
    private boolean ackFlag;
    private boolean synFlag;
    private boolean finFlag;
    private boolean rstFlag;
    private boolean pshFlag;
    private boolean urgFlag;
    
    // 添加唯一标识符用于追踪
    private String uniqueId;
    private String processingStatus;
    private long processingStartTime;
    private long processingEndTime;
    private String processingThread;
    
    public PacketInfo() {
        // 生成唯一标识符
        this.uniqueId = UUID.randomUUID().toString();
        this.processingStatus = "CREATED";
        this.processingStartTime = System.currentTimeMillis();
        this.processingThread = Thread.currentThread().getName();
    }
    
    public int getNumber() {
        return number;
    }
    
    public void setNumber(int number) {
        this.number = number;
    }
    
    public long getTimestamp() {
        return timestamp;
    }
    
    public void setTimestamp(long timestamp) {
        this.timestamp = timestamp;
    }
    
    public String getTimeStr() {
        return timeStr;
    }
    
    public void setTimeStr(String timeStr) {
        this.timeStr = timeStr;
    }
    
    public String getSource() {
        return source;
    }
    
    public void setSource(String source) {
        this.source = source;
    }
    
    public String getDestination() {
        return destination;
    }
    
    public void setDestination(String destination) {
        this.destination = destination;
    }
    
    public String getProtocol() {
        return protocol;
    }
    
    public void setProtocol(String protocol) {
        this.protocol = protocol;
    }
    
    public int getLength() {
        return length;
    }
    
    public void setLength(int length) {
        this.length = length;
    }
    
    public String getInfo() {
        return info;
    }
    
    public void setInfo(String info) {
        this.info = info;
    }
    
    public String getDetails() {
        return details;
    }
    
    public void setDetails(String details) {
        this.details = details;
    }
    
    public byte[] getRawData() {
        return rawData;
    }
    
    public void setRawData(byte[] rawData) {
        this.rawData = rawData;
    }
    
    // 唯一标识符相关方法
    public String getUniqueId() {
        return uniqueId;
    }
    
    public void setUniqueId(String uniqueId) {
        this.uniqueId = uniqueId;
    }
    
    // 处理状态相关方法
    public String getProcessingStatus() {
        return processingStatus;
    }
    
    public void setProcessingStatus(String processingStatus) {
        this.processingStatus = processingStatus;
    }
    
    public long getProcessingStartTime() {
        return processingStartTime;
    }
    
    public void setProcessingStartTime(long processingStartTime) {
        this.processingStartTime = processingStartTime;
    }
    
    public long getProcessingEndTime() {
        return processingEndTime;
    }
    
    public void setProcessingEndTime(long processingEndTime) {
        this.processingEndTime = processingEndTime;
    }
    
    public String getProcessingThread() {
        return processingThread;
    }
    
    public void setProcessingThread(String processingThread) {
        this.processingThread = processingThread;
    }
    
    // 处理时间计算方法
    public long getProcessingDuration() {
        if (processingEndTime > 0 && processingStartTime > 0) {
            return processingEndTime - processingStartTime;
        }
        return -1;
    }
    
    // 状态更新方法
    public void markAsProcessing() {
        this.processingStatus = "PROCESSING";
        this.processingStartTime = System.currentTimeMillis();
        this.processingThread = Thread.currentThread().getName();
    }
    
    public void markAsProcessed() {
        this.processingStatus = "PROCESSED";
        this.processingEndTime = System.currentTimeMillis();
    }
    
    public void markAsFailed(String errorMessage) {
        this.processingStatus = "FAILED: " + errorMessage;
        this.processingEndTime = System.currentTimeMillis();
    }
    
    public void markAsCached() {
        this.processingStatus = "CACHED";
    }
    
    public void markAsDatabaseInserted() {
        this.processingStatus = "DATABASE_INSERTED";
        this.processingEndTime = System.currentTimeMillis();
    }
    
    // 获取追踪信息
    public String getTrackingInfo() {
        StringBuilder sb = new StringBuilder();
        sb.append("Packet #").append(number)
          .append(" [ID: ").append(uniqueId).append("]")
          .append(" - Status: ").append(processingStatus)
          .append(" - Thread: ").append(processingThread);
        
        if (processingStartTime > 0) {
            sb.append(" - Start: ").append(processingStartTime);
        }
        
        if (processingEndTime > 0) {
            sb.append(" - End: ").append(processingEndTime);
            long duration = getProcessingDuration();
            if (duration > 0) {
                sb.append(" - Duration: ").append(duration).append("ms");
            }
        }
        
        return sb.toString();
    }
    
    @Override
    public String toString() {
        return getTrackingInfo();
    }
    
    // TCP标志位相关方法
    public boolean isAckFlag() {
        return ackFlag;
    }
    
    public void setAckFlag(boolean ackFlag) {
        this.ackFlag = ackFlag;
    }
    
    public boolean isSynFlag() {
        return synFlag;
    }
    
    public void setSynFlag(boolean synFlag) {
        this.synFlag = synFlag;
    }
    
    public boolean isFinFlag() {
        return finFlag;
    }
    
    public void setFinFlag(boolean finFlag) {
        this.finFlag = finFlag;
    }
    
    public boolean isRstFlag() {
        return rstFlag;
    }
    
    public void setRstFlag(boolean rstFlag) {
        this.rstFlag = rstFlag;
    }
    
    public boolean isPshFlag() {
        return pshFlag;
    }
    
    public void setPshFlag(boolean pshFlag) {
        this.pshFlag = pshFlag;
    }
    
    public boolean isUrgFlag() {
        return urgFlag;
    }
    
    public void setUrgFlag(boolean urgFlag) {
        this.urgFlag = urgFlag;
    }
    
    // 获取TCP标志位字符串表示
    public String getTcpFlagsString() {
        StringBuilder flags = new StringBuilder();
        if (synFlag) flags.append("SYN ");
        if (ackFlag) flags.append("ACK ");
        if (finFlag) flags.append("FIN ");
        if (rstFlag) flags.append("RST ");
        if (pshFlag) flags.append("PSH ");
        if (urgFlag) flags.append("URG ");
        
        if (flags.length() == 0) {
            return "";
        }
        // 移除最后一个空格并添加括号
        String result = flags.toString().trim();
        return "[" + result + "]";
    }
    
    // 获取TCP标志位详细描述
    public String getTcpFlagsDetailed() {
        StringBuilder details = new StringBuilder();
        if (synFlag) details.append("SYN(同步)");
        if (ackFlag) details.append(" ACK(确认)");
        if (finFlag) details.append(" FIN(结束)");
        if (rstFlag) details.append(" RST(重置)");
        if (pshFlag) details.append(" PSH(推送)");
        if (urgFlag) details.append(" URG(紧急)");
        
        if (details.length() == 0) {
            return "无标志位";
        }
        return details.toString().trim();
    }
    
    // 应用层协议信息
    private String applicationProtocol = "";
    private String applicationInfo = "";
    
    // 域名相关字段
    private String domainName = "";
    private String queryDomain = "";
    private String responseDomain = "";
    private String hostHeader = "";
    
    public String getApplicationProtocol() {
        return applicationProtocol;
    }
    
    public void setApplicationProtocol(String applicationProtocol) {
        this.applicationProtocol = applicationProtocol;
    }
    
    public String getApplicationInfo() {
        return applicationInfo;
    }
    
    public void setApplicationInfo(String applicationInfo) {
        this.applicationInfo = applicationInfo;
    }
    
    // 域名相关方法
    public String getDomainName() {
        return domainName;
    }
    
    public void setDomainName(String domainName) {
        this.domainName = domainName;
    }
    
    public String getQueryDomain() {
        return queryDomain;
    }
    
    public void setQueryDomain(String queryDomain) {
        this.queryDomain = queryDomain;
    }
    
    public String getResponseDomain() {
        return responseDomain;
    }
    
    public void setResponseDomain(String responseDomain) {
        this.responseDomain = responseDomain;
    }
    
    public String getHostHeader() {
        return hostHeader;
    }
    
    public void setHostHeader(String hostHeader) {
        this.hostHeader = hostHeader;
    }
    
    // 获取应用层信息摘要
    public String getApplicationSummary() {
        if (applicationProtocol.isEmpty() && applicationInfo.isEmpty()) {
            return "无应用层信息";
        }
        
        StringBuilder sb = new StringBuilder();
        if (!applicationProtocol.isEmpty()) {
            sb.append("[").append(applicationProtocol).append("]");
        }
        if (!applicationInfo.isEmpty()) {
            if (sb.length() > 0) sb.append(" ");
            sb.append(applicationInfo);
        }
        return sb.toString();
    }
    
    // 获取TCP标志位表格格式显示
    public String getTcpFlagsTable() {
        StringBuilder table = new StringBuilder();
        table.append("TCP标志位详细信息:\n");
        table.append("┌─────────────────┬─────────┬─────────────┐\n");
        table.append("│ 标志位          │ 状态    │ 含义        │\n");
        table.append("├─────────────────┼─────────┼─────────────┤\n");
        table.append(String.format("│ SYN(同步)      │ %-7s │ 建立连接    │\n", synFlag ? "✓" : "✗"));
        table.append(String.format("│ ACK(确认)      │ %-7s │ 确认收到    │\n", ackFlag ? "✓" : "✗"));
        table.append(String.format("│ FIN(结束)      │ %-7s │ 关闭连接    │\n", finFlag ? "✓" : "✗"));
        table.append(String.format("│ RST(重置)      │ %-7s │ 重置连接    │\n", rstFlag ? "✓" : "✗"));
        table.append(String.format("│ PSH(推送)      │ %-7s │ 立即发送    │\n", pshFlag ? "✓" : "✗"));
        table.append(String.format("│ URG(紧急)      │ %-7s │ 紧急数据    │\n", urgFlag ? "✓" : "✗"));
        table.append("└─────────────────┴─────────┴─────────────┘");
        return table.toString();
    }
    
    // 获取TCP标志位十六进制值
    public String getTcpFlagsHex() {
        int flags = 0;
        if (urgFlag) flags |= 0x20;
        if (ackFlag) flags |= 0x10;
        if (pshFlag) flags |= 0x08;
        if (rstFlag) flags |= 0x04;
        if (synFlag) flags |= 0x02;
        if (finFlag) flags |= 0x01;
        return String.format("0x%02X", flags);
    }
}