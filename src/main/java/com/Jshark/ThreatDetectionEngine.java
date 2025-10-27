package com.Jshark;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;
import com.Jshark.config.RuleConfiguration;

/**
 * 威胁检测引擎 - 集成机器学习和规则引擎的综合威胁检测系统
 */
public class ThreatDetectionEngine {
    
    private static final Logger logger = Logger.getLogger(ThreatDetectionEngine.class.getName());
    
    private MLThreatDetector mlDetector;
    private RuleEngineThreatDetector ruleDetector;
    private boolean mlEnabled;
    private boolean ruleEnabled;
    private ThreatCombiner threatCombiner;
    private RuleConfiguration config;
    
    public ThreatDetectionEngine() {
        this(true, true, RuleConfiguration.getDefaultConfig()); // 默认启用两种检测方法
    }
    
    public ThreatDetectionEngine(boolean enableML, boolean enableRules) {
        this(enableML, enableRules, RuleConfiguration.getDefaultConfig());
    }
    
    public ThreatDetectionEngine(boolean enableML, boolean enableRules, RuleConfiguration config) {
        this.mlEnabled = enableML;
        this.ruleEnabled = enableRules;
        this.config = config;
        
        if (mlEnabled) {
            mlDetector = new MLThreatDetector();
        }
        
        if (ruleEnabled) {
            ruleDetector = new RuleEngineThreatDetector(config);
        }
        
        threatCombiner = new ThreatCombiner();
        logger.info("威胁检测引擎初始化完成 - ML: " + mlEnabled + ", Rules: " + ruleEnabled);
    }
    
    /**
     * 处理单个数据包
     */
    public DetectionResult processPacket(PacketInfo packet) {
        DetectionResult result = new DetectionResult(packet);
        
        try {
            // 使用规则引擎检测
            if (ruleEnabled && ruleDetector != null) {
                ruleDetector.processPacket(packet);
                List<RuleEngineThreatDetector.RuleThreatAlert> ruleAlerts = ruleDetector.getDetectedAlerts();
                if (!ruleAlerts.isEmpty()) {
                    result.addRuleAlerts(ruleAlerts);
                }
            }
            
            // 使用机器学习检测（需要先准备流量统计信息）
            if (mlEnabled && mlDetector != null) {
                try {
                    MLThreatDetector.FlowStatistics stats = createFlowStatistics(packet);
                    MLThreatDetector.ThreatPrediction prediction = mlDetector.detectThreat(packet, stats);
                    result.setMachineLearningPrediction(prediction);
                } catch (Exception e) {
                    // 机器学习检测失败，继续使用规则引擎的结果
                    logger.warning("机器学习检测失败: " + e.getMessage() + "，将继续使用规则引擎检测结果");
                    // 这里不抛出异常，确保程序能继续运行
                }
            }
            
            // 组合两种检测结果
            result = threatCombiner.combineResults(result);
            
        } catch (Exception e) {
            logger.severe("处理数据包时出错: " + e.getMessage());
            result.addError(e.getMessage());
        }
        
        return result;
    }
    
    /**
     * 处理批量数据包
     */
    public List<DetectionResult> processPackets(List<PacketInfo> packets) {
        List<DetectionResult> results = new ArrayList<>();
        
        if (packets == null || packets.isEmpty()) {
            return results;
        }
        
        // 对于规则引擎，批量处理更高效
        if (ruleEnabled && ruleDetector != null) {
            // 先清除之前可能存在的警报，避免累积
            ruleDetector.clearAlerts();
            // 批量处理所有数据包
            ruleDetector.processPackets(packets);
            
            // 为每个数据包创建结果对象，只包含该数据包的特定警报
            Map<String, List<RuleEngineThreatDetector.RuleThreatAlert>> packetAlerts = ruleDetector.getPacketAlertsMap();
            
            for (PacketInfo packet : packets) {
                DetectionResult result = new DetectionResult(packet);
                
                // 添加特定于该数据包的规则警报
                String packetKey = packet.getSource() + "_" + packet.getDestination() + "_" + packet.getTimestamp();
                if (packetAlerts.containsKey(packetKey)) {
                    result.addRuleAlerts(packetAlerts.get(packetKey));
                }
                
                // 添加机器学习检测结果（如果启用）
                if (mlEnabled && mlDetector != null) {
                    try {
                        MLThreatDetector.FlowStatistics stats = createFlowStatistics(packet);
                        MLThreatDetector.ThreatPrediction prediction = mlDetector.detectThreat(packet, stats);
                        result.setMachineLearningPrediction(prediction);
                    } catch (Exception e) {
                        logger.warning("机器学习检测失败: " + e.getMessage());
                    }
                }
                
                // 组合检测结果
                result = threatCombiner.combineResults(result);
                results.add(result);
            }
        } else {
            // 如果规则引擎未启用，仍按原方式处理每个数据包
            for (PacketInfo packet : packets) {
                results.add(processPacket(packet));
            }
        }
        
        return results;
    }
    
    /**
     * 创建流量统计信息
     */
    private MLThreatDetector.FlowStatistics createFlowStatistics(PacketInfo packet) {
        MLThreatDetector.FlowStatistics stats = new MLThreatDetector.FlowStatistics();
        stats.updateWithPacket(packet);
        
        // 简单的请求响应比计算
        if (packet.getInfo() != null) {
            if (packet.getInfo().contains("GET ") || packet.getInfo().contains("POST ") || 
                packet.getInfo().contains("PUT ") || packet.getInfo().contains("DELETE ")) {
                // 这是一个请求
                stats.setRequestResponseRatio(stats.getRequestResponseRatio() + 0.1);
            } else if (packet.getInfo().matches(".*\\d{3} .*")) { // 简单匹配HTTP状态码
                // 这可能是一个响应
                stats.setRequestResponseRatio(stats.getRequestResponseRatio() - 0.1);
            }
        }
        
        return stats;
    }
    
    /**
     * 获取所有检测到的威胁警报
     */
    public List<RuleEngineThreatDetector.RuleThreatAlert> getAllAlerts() {
        if (ruleEnabled && ruleDetector != null) {
            return ruleDetector.getDetectedAlerts();
        }
        return new ArrayList<>();
    }
    
    /**
     * 清除所有警报
     */
    public void clearAllAlerts() {
        if (ruleEnabled && ruleDetector != null) {
            ruleDetector.clearAlerts();
        }
    }
    
    /**
     * 设置机器学习分类器类型
     */
    public boolean setClassifierType(String type) {
        if (!mlEnabled || mlDetector == null) {
            logger.warning("机器学习检测未启用");
            return false;
        }
        
        try {
            mlDetector.setClassifierType(type);
            return true;
        } catch (Exception e) {
            logger.severe("设置分类器类型失败: " + e.getMessage());
            return false;
        }
    }
    
    /**
     * 添加自定义规则
     */
    public boolean addCustomRule(String ruleName, String condition, String action) {
        if (!ruleEnabled || ruleDetector == null) {
            logger.warning("规则引擎检测未启用");
            return false;
        }
        
        return ruleDetector.addCustomRule(ruleName, condition, action);
    }
    
    /**
     * 启用或禁用机器学习检测
     */
    public void setMlEnabled(boolean enabled) {
        if (enabled && mlDetector == null) {
            mlDetector = new MLThreatDetector();
        }
        mlEnabled = enabled;
        logger.info("机器学习检测已" + (enabled ? "启用" : "禁用"));
    }
    
    /**
     * 启用或禁用规则引擎检测
     */
    public void setRuleEnabled(boolean enabled) {
        if (enabled && ruleDetector == null) {
            ruleDetector = new RuleEngineThreatDetector(config);
        }
        ruleEnabled = enabled;
        logger.info("规则引擎检测已" + (enabled ? "启用" : "禁用"));
    }
    
    /**
     * 更新配置并重新加载规则引擎
     */
    public void updateConfig(RuleConfiguration newConfig) {
        this.config = newConfig;
        
        if (ruleEnabled && ruleDetector != null) {
            ruleDetector.updateConfig(newConfig);
            logger.info("威胁检测引擎配置已更新");
        }
    }
    
    /**
     * 获取当前配置
     */
    public RuleConfiguration getConfig() {
        return config;
    }
    
    /**
     * 关闭威胁检测引擎
     */
    public void shutdown() {
        if (ruleDetector != null) {
            ruleDetector.shutdown();
        }
        logger.info("威胁检测引擎已关闭");
    }
    
    /**
     * 威胁检测结果类
     */
    public static class DetectionResult {
        private PacketInfo packet;
        private MLThreatDetector.ThreatPrediction mlPrediction;
        private List<RuleEngineThreatDetector.RuleThreatAlert> ruleAlerts;
        private String combinedThreatType;
        private double combinedConfidence;
        private List<String> errors;
        private boolean isThreat;
        
        public DetectionResult(PacketInfo packet) {
            this.packet = packet;
            this.ruleAlerts = new ArrayList<>();
            this.errors = new ArrayList<>();
            this.combinedConfidence = 0.0;
            this.isThreat = false;
        }
        
        public void setMachineLearningPrediction(MLThreatDetector.ThreatPrediction prediction) {
            this.mlPrediction = prediction;
            if (prediction != null && prediction.isThreat()) {
                this.isThreat = true;
            }
        }
        
        public void addRuleAlerts(List<RuleEngineThreatDetector.RuleThreatAlert> alerts) {
            this.ruleAlerts.addAll(alerts);
            if (!alerts.isEmpty()) {
                this.isThreat = true;
            }
        }
        
        public void addError(String error) {
            this.errors.add(error);
        }
        
        // Getters and setters
        public PacketInfo getPacket() { return packet; }
        public MLThreatDetector.ThreatPrediction getMlPrediction() { return mlPrediction; }
        public List<RuleEngineThreatDetector.RuleThreatAlert> getRuleAlerts() { return ruleAlerts; }
        public String getCombinedThreatType() { return combinedThreatType; }
        public void setCombinedThreatType(String type) { this.combinedThreatType = type; }
        public double getCombinedConfidence() { return combinedConfidence; }
        public void setCombinedConfidence(double confidence) { this.combinedConfidence = confidence; }
        public List<String> getErrors() { return errors; }
        public boolean isThreat() { return isThreat; }
        public void setThreat(boolean isThreat) { this.isThreat = isThreat; }
        
        @Override
        public String toString() {
            StringBuilder sb = new StringBuilder();
            sb.append("检测结果: ");
            if (isThreat) {
                sb.append("威胁检测到! [");
                sb.append(combinedThreatType != null ? combinedThreatType : "多类型威胁");
                sb.append("] 置信度: " + String.format("%.2f%%", combinedConfidence * 100));
                
                if (!ruleAlerts.isEmpty()) {
                    sb.append("\n  规则引擎警报: ");
                    for (int i = 0; i < ruleAlerts.size(); i++) {
                        if (i > 0) sb.append("; ");
                        sb.append(ruleAlerts.get(i).getAlertType());
                    }
                }
                
                if (mlPrediction != null) {
                    sb.append("\n  机器学习预测: " + mlPrediction.getThreatType());
                }
            } else {
                sb.append("正常流量");
            }
            
            if (!errors.isEmpty()) {
                sb.append("\n  错误: " + String.join(", ", errors));
            }
            
            return sb.toString();
        }
    }
    
    /**
     * 威胁结果组合器 - 智能合并机器学习和规则引擎的检测结果
     */
    private static class ThreatCombiner {
        
        public DetectionResult combineResults(DetectionResult result) {
            // 如果没有任何检测结果，直接返回
            if (result.getMlPrediction() == null && result.getRuleAlerts().isEmpty()) {
                return result;
            }
            
            // 确定最终威胁类型和置信度
            String finalType = "normal";
            double finalConfidence = 0.0;
            
            // 规则引擎警报优先级较高
            if (!result.getRuleAlerts().isEmpty()) {
                // 选择最严重的规则警报
                RuleEngineThreatDetector.RuleThreatAlert mostSevere = getMostSevereAlert(result.getRuleAlerts());
                finalType = mostSevere.getAlertType();
                finalConfidence = mostSevere.getConfidence();
                
                // 如果有机器学习结果，可以调整置信度
                if (result.getMlPrediction() != null && result.getMlPrediction().isThreat()) {
                    // 如果两种方法检测到的威胁类型相似，提高置信度
                    if (areSimilarThreats(finalType, result.getMlPrediction().getThreatType())) {
                        finalConfidence = Math.min(0.99, (finalConfidence + result.getMlPrediction().getConfidence()) / 2 * 1.1);
                    } else {
                        // 加权平均
                        finalConfidence = (finalConfidence * 0.7 + result.getMlPrediction().getConfidence() * 0.3);
                    }
                }
            } 
            // 只有机器学习结果
            else if (result.getMlPrediction() != null) {
                finalType = result.getMlPrediction().getThreatType();
                finalConfidence = result.getMlPrediction().getConfidence();
            }
            
            result.setCombinedThreatType(finalType);
            result.setCombinedConfidence(finalConfidence);
            result.setThreat(!"normal".equals(finalType));
            
            return result;
        }
        
        /**
         * 获取最严重的警报
         */
        private RuleEngineThreatDetector.RuleThreatAlert getMostSevereAlert(List<RuleEngineThreatDetector.RuleThreatAlert> alerts) {
            RuleEngineThreatDetector.RuleThreatAlert mostSevere = alerts.get(0);
            
            for (RuleEngineThreatDetector.RuleThreatAlert alert : alerts) {
                // 优先级：高 > 中 > 低
                if (compareSeverity(alert.getSeverity(), mostSevere.getSeverity()) > 0) {
                    mostSevere = alert;
                } 
                // 相同严重级别，选择置信度更高的
                else if (compareSeverity(alert.getSeverity(), mostSevere.getSeverity()) == 0 && 
                         alert.getConfidence() > mostSevere.getConfidence()) {
                    mostSevere = alert;
                }
            }
            
            return mostSevere;
        }
        
        /**
         * 比较两个严重级别的优先级
         */
        private int compareSeverity(String severity1, String severity2) {
            Map<String, Integer> severityMap = new HashMap<>();
            severityMap.put("高", 3);
            severityMap.put("中", 2);
            severityMap.put("低", 1);
            
            int s1 = severityMap.getOrDefault(severity1, 0);
            int s2 = severityMap.getOrDefault(severity2, 0);
            
            return Integer.compare(s1, s2);
        }
        
        /**
         * 判断两种威胁类型是否相似
         */
        private boolean areSimilarThreats(String ruleType, String mlType) {
            // SQL注入相关
            if ((ruleType.contains("SQL") || ruleType.contains("INJECTION")) && 
                mlType.equals("injection")) {
                return true;
            }
            
            // 端口扫描相关
            if (ruleType.contains("PORT") && mlType.equals("port_scan")) {
                return true;
            }
            
            // 暴力破解相关
            if (ruleType.contains("BRUTE_FORCE") && mlType.equals("brute_force")) {
                return true;
            }
            
            // DDoS相关
            if (ruleType.contains("DDoS") && mlType.equals("ddos")) {
                return true;
            }
            
            // 数据窃取相关
            if (ruleType.contains("DATA") && mlType.equals("data_theft")) {
                return true;
            }
            
            return false;
        }
    }
}