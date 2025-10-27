package com.Jshark;

import weka.classifiers.Classifier;
import weka.classifiers.functions.Logistic;
import weka.classifiers.lazy.IBk;
import weka.classifiers.trees.J48;
import weka.core.Attribute;
import weka.core.DenseInstance;
import weka.core.Instances;
import weka.filters.Filter;
import weka.filters.unsupervised.attribute.Normalize;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * 基于机器学习的威胁检测器 - 使用Weka库实现
 */
public class MLThreatDetector {
    
    private Classifier classifier;
    private Instances trainingDataset;
    private Instances dataStructure;
    private Normalize filter;
    private boolean initialized = false;
    
    private boolean isAvailable = true;
    private String currentClassifierType = "J48"; // 默认分类器类型
    private boolean isTrained = false; // 标记模型是否已训练，供外部查询训练状态
    
    /**
     * 构造函数 - 初始化机器学习威胁检测器
     */
    public MLThreatDetector() {
        // 检查Weka库是否可用
        if (!isWekaAvailable()) {
            System.err.println("Weka库不可用，机器学习威胁检测功能将被禁用");
            this.isAvailable = false;
            return;
        }
        
        initialize();
    }
    
    /**
     * 检查Weka库是否可用
     */
    private boolean isWekaAvailable() {
        try {
            Class.forName("weka.classifiers.Classifier");
            return true;
        } catch (ClassNotFoundException e) {
            return false;
        }
    }
    
    /**
     * 初始化分类器
     */
    private void initializeClassifier(String classifierType) throws Exception {
        switch (classifierType.toUpperCase()) {
            case "J48":
                this.classifier = new J48();
                break;
            case "KNN":
            case "IBk":
                this.classifier = new IBk(3);
                break;
            case "LOGISTIC":
            case "LOGISTIC_REGRESSION":
                this.classifier = new Logistic();
                break;
            default:
                System.out.println("未知的分类器类型: " + classifierType + "，使用默认的J48分类器");
                this.classifier = new J48();
                break;
        }
        this.currentClassifierType = classifierType;
        this.isTrained = false;
    }
    
    /**
     * 初始化机器学习模型
     */
    private void initialize() {
        if (!isAvailable) {
            System.err.println("Weka库不可用，无法初始化机器学习威胁检测器");
            return;
        }
        
        try {
            // 准备数据结构（特征集）
            ArrayList<Attribute> attributes = createAttributes();
            dataStructure = new Instances("network_traffic", attributes, 0);
            dataStructure.setClassIndex(attributes.size() - 1);
            
            // 初始化分类器（默认使用决策树分类器）
            classifier = new J48();
            this.currentClassifierType = "J48";
            
            // 准备数据标准化过滤器
            filter = new Normalize();
            filter.setInputFormat(dataStructure);
            
            // 在实际应用中，这里应该加载或训练模型
            // 为了演示，我们使用简单的训练数据
            trainWithSampleData();
            
            initialized = true;
            System.out.println("机器学习威胁检测器初始化完成，默认使用J48分类器");
        } catch (Exception e) {
            System.err.println("机器学习威胁检测器初始化失败: " + e.getMessage());
            this.isAvailable = false;
        }
    }
    
    /**
     * 创建属性（特征）列表
     */
    private ArrayList<Attribute> createAttributes() {
        ArrayList<Attribute> attributes = new ArrayList<>();
        
        // 数值型特征
        attributes.add(new Attribute("packet_size"));
        attributes.add(new Attribute("duration"));
        attributes.add(new Attribute("source_port"));
        attributes.add(new Attribute("destination_port"));
        attributes.add(new Attribute("packet_count"));
        attributes.add(new Attribute("byte_count"));
        attributes.add(new Attribute("request_response_ratio"));
        
        // 类别属性（标签）
        List<String> classValues = new ArrayList<>();
        classValues.add("normal");
        classValues.add("port_scan");
        classValues.add("brute_force");
        classValues.add("ddos");
        classValues.add("injection");
        classValues.add("data_theft");
        attributes.add(new Attribute("threat_type", classValues));
        
        return attributes;
    }
    
    /**
     * 使用样本数据训练模型
     */
    private void trainWithSampleData() throws Exception {
        trainingDataset = new Instances(dataStructure);
        
        // 添加正常流量样本
        addSample(trainingDataset, 100, 0.01, 12345, 80, 1, 100, 1.0, "normal");
        addSample(trainingDataset, 150, 0.02, 12346, 443, 1, 150, 1.0, "normal");
        addSample(trainingDataset, 200, 0.03, 12347, 22, 1, 200, 1.0, "normal");
        
        // 添加端口扫描样本
        addSample(trainingDataset, 60, 0.001, 12348, 21, 10, 600, 1.0, "port_scan");
        addSample(trainingDataset, 60, 0.001, 12348, 22, 10, 600, 1.0, "port_scan");
        addSample(trainingDataset, 60, 0.001, 12348, 23, 10, 600, 1.0, "port_scan");
        
        // 添加暴力破解样本
        addSample(trainingDataset, 80, 0.05, 12349, 22, 20, 1600, 0.1, "brute_force");
        addSample(trainingDataset, 90, 0.05, 12350, 8080, 15, 1350, 0.2, "brute_force");
        
        // 添加DDoS样本
        addSample(trainingDataset, 50, 0.005, 12351, 80, 100, 5000, 0.0, "ddos");
        addSample(trainingDataset, 40, 0.005, 12352, 80, 150, 6000, 0.0, "ddos");
        
        // 添加注入攻击样本
        addSample(trainingDataset, 250, 0.1, 12353, 80, 3, 750, 1.0, "injection");
        addSample(trainingDataset, 300, 0.1, 12354, 443, 3, 900, 1.0, "injection");
        
        // 添加数据窃取样本
        addSample(trainingDataset, 1000, 5.0, 12355, 443, 1, 100000, 2.0, "data_theft");
        addSample(trainingDataset, 2000, 10.0, 12356, 80, 1, 500000, 3.0, "data_theft");
        
        // 标准化数据
        Instances filteredData = Filter.useFilter(trainingDataset, filter);
        
        // 训练分类器
        classifier.buildClassifier(filteredData);
    }
    
    /**
     * 向数据集添加样本
     */
    private void addSample(Instances dataset, double packetSize, double duration, int sourcePort, 
                          int destPort, int packetCount, int byteCount, double rrRatio, String label) {
        double[] values = new double[dataset.numAttributes()];
        values[0] = packetSize;
        values[1] = duration;
        values[2] = sourcePort;
        values[3] = destPort;
        values[4] = packetCount;
        values[5] = byteCount;
        values[6] = rrRatio;
        values[7] = dataset.attribute(7).indexOfValue(label);
        
        dataset.add(new DenseInstance(1.0, values));
    }
    
    /**
     * 使用机器学习模型检测威胁
     */
    public ThreatPrediction detectThreat(PacketInfo packet, FlowStatistics stats) {
        if (!isAvailable) {
            System.err.println("机器学习威胁检测功能不可用，Weka库未找到，使用基本特征检测作为备选");
            return detectUsingBasicFeatures(packet, stats);
        }
        
        if (!initialized) {
            System.out.println("机器学习检测器未初始化，使用基本特征检测");
            return detectUsingBasicFeatures(packet, stats);
        }
        
        try {
            // 创建测试实例
            double[] values = new double[dataStructure.numAttributes()];
            values[0] = packet.getLength();
            values[1] = stats.getDuration();
            values[2] = extractPort(packet.getSource());
            values[3] = extractPort(packet.getDestination());
            values[4] = stats.getPacketCount();
            values[5] = stats.getByteCount();
            values[6] = stats.getRequestResponseRatio();
            
            DenseInstance instance = new DenseInstance(1.0, values);
            instance.setDataset(dataStructure);
            
            // 应用相同的标准化
            filter.input(instance);
            DenseInstance filteredInstance = (DenseInstance) filter.output();
            filteredInstance.setDataset(dataStructure);
            
            // 进行预测
            double classIndex = classifier.classifyInstance(filteredInstance);
            String predictedClass = dataStructure.classAttribute().value((int) classIndex);
            
            // 获取置信度（对于不同的分类器，获取置信度的方式可能不同）
            double confidence = 0.0;
            if (classifier instanceof J48) {
                // 对于J48分类器，我们使用简单的置信度估计
                confidence = estimateConfidence(predictedClass, packet, stats);
            } else {
                double[] distributions = classifier.distributionForInstance(filteredInstance);
                confidence = distributions[(int) classIndex];
            }
            
            return new ThreatPrediction(predictedClass, confidence);
        } catch (Exception e) {
            System.err.println("威胁检测过程出错: " + e.getMessage());
            return new ThreatPrediction("detection_error", 0.0);
        }
    }
    
    /**
     * 估计威胁检测的置信度
     */
    private double estimateConfidence(String predictedClass, PacketInfo packet, FlowStatistics stats) {
        switch (predictedClass) {
            case "normal":
                return 0.8 - (stats.getPacketCount() > 100 ? 0.1 : 0) - 
                       (packet.getLength() > 1000 ? 0.1 : 0);
            case "port_scan":
                return 0.7 + (stats.getDestinationPorts().size() > 5 ? 0.2 : 0);
            case "brute_force":
                return 0.7 + (stats.getFailedAttempts() > 5 ? 0.2 : 0);
            case "ddos":
                return 0.75 + (stats.getPacketCount() > 500 ? 0.2 : 0);
            case "injection":
                return 0.85; // 注入攻击通常有较高的确定性
            case "data_theft":
                return 0.7 + (stats.getByteCount() > 100000 ? 0.2 : 0);
            default:
                return 0.5;
        }
    }
    
    /**
     * 使用基本特征检测威胁（当机器学习不可用时的备选方案）
     */
    private ThreatPrediction detectUsingBasicFeatures(PacketInfo packet, FlowStatistics stats) {
        // 简单的特征检测逻辑
        if (stats.getPacketCount() > 1000 && stats.getRequestResponseRatio() < 0.1) {
            return new ThreatPrediction("ddos", 0.8);
        } else if (stats.getFailedAttempts() > 10) {
            return new ThreatPrediction("brute_force", 0.85);
        } else if (stats.getDestinationPorts().size() > 10) {
            return new ThreatPrediction("port_scan", 0.75);
        } else if (stats.getByteCount() > 500000) {
            return new ThreatPrediction("data_theft", 0.7);
        } else {
            return new ThreatPrediction("normal", 0.9);
        }
    }
    
    /**
     * 从地址字符串提取端口号
     */
    private int extractPort(String address) {
        if (address != null && address.contains(":")) {
            try {
                String[] parts = address.split(":");
                return Integer.parseInt(parts[1]);
            } catch (Exception e) {
                return 0;
            }
        }
        return 0;
    }
    
    /**
     * 设置分类器类型
     */
    public boolean setClassifierType(String type) {
        if (!isAvailable) {
            System.err.println("机器学习功能不可用，无法更改分类器类型");
            return false;
        }
        
        try {
            initializeClassifier(type);
            System.out.println("分类器类型已更改为: " + type);
            
            // 重新训练模型
            if (trainingDataset != null && trainingDataset.numInstances() > 0) {
                Instances filteredData = Filter.useFilter(trainingDataset, filter);
                classifier.buildClassifier(filteredData);
                this.isTrained = true;
            }
            return true;
        } catch (Exception e) {
            System.err.println("更改分类器类型失败: " + e.getMessage());
            return false;
        }
    }
    
    /**
     * 威胁预测结果类
     */
    public static class ThreatPrediction {
        private String threatType;
        private double confidence;
        
        public ThreatPrediction(String threatType, double confidence) {
            this.threatType = threatType;
            this.confidence = confidence;
        }
        
        public String getThreatType() {
            return threatType;
        }
        
        public double getConfidence() {
            return confidence;
        }
        
        public boolean isThreat() {
            return !"normal".equals(threatType) && !"detection_error".equals(threatType) && !"ml_not_available".equals(threatType);
        }
        
        @Override
        public String toString() {
            return String.format("威胁类型: %s, 置信度: %.2f%%", 
                    threatType, confidence * 100);
        }
    }
    
    /**
     * 流量统计信息类，用于机器学习特征提取
     */
    public static class FlowStatistics {
        private long duration;
        private int packetCount;
        private int byteCount;
        private double requestResponseRatio;
        private Set<Integer> destinationPorts;
        private int failedAttempts;
        
        public FlowStatistics() {
            this.destinationPorts = new HashSet<>();
        }
        
        public void updateWithPacket(PacketInfo packet) {
            packetCount++;
            byteCount += packet.getLength();
            // 更新其他统计信息
        }
        
        // Getters and setters
        public long getDuration() { return duration; }
        public void setDuration(long duration) { this.duration = duration; }
        public int getPacketCount() { return packetCount; }
        public int getByteCount() { return byteCount; }
        public double getRequestResponseRatio() { return requestResponseRatio; }
        public void setRequestResponseRatio(double ratio) { this.requestResponseRatio = ratio; }
        public Set<Integer> getDestinationPorts() { return destinationPorts; }
        public int getFailedAttempts() { return failedAttempts; }
        public void setFailedAttempts(int attempts) { this.failedAttempts = attempts; }
    }
}