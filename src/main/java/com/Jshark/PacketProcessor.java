package com.Jshark;

import org.pcap4j.core.*;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.TcpPacket;
import org.pcap4j.packet.UdpPacket;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.DnsPacket;
import org.pcap4j.packet.ArpPacket;
import org.pcap4j.packet.EthernetPacket;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
public class PacketProcessor {
    private DatabaseManager dbManager;
    private DateTimeFormatter timeFormatter;
    private PcapHandle captureHandle;
    private ExecutorService captureThread;
    private boolean isCapturing = false;
    private boolean isPaused = false;
    private AtomicInteger capturedPacketCount = new AtomicInteger(0);
    private CaptureCallback captureCallback;
    private ProtocolStatistics protocolStatistics;
    private StreamTracker streamTracker;
    private FlowGraphManager flowGraphManager;
    
    // 内存缓存优化
    private static final int CACHE_SIZE = 1000;
    private final java.util.concurrent.ConcurrentLinkedQueue<PacketInfo> packetCache = new java.util.concurrent.ConcurrentLinkedQueue<>();
    
    // 错误统计
    private AtomicInteger failedPacketCount = new AtomicInteger(0);
    private AtomicInteger invalidPacketCount = new AtomicInteger(0);
    
    // 错误处理器
    private final ErrorHandler errorHandler = ErrorHandler.getInstance(); // 使用单例模式
    
    // 线程池优化
    private final ExecutorService packetProcessingPool = java.util.concurrent.Executors.newFixedThreadPool(
        Runtime.getRuntime().availableProcessors(),
        r -> {
            Thread t = new Thread(r, "PacketProcessor-Worker");
            t.setDaemon(true);
            return t;
        }
    );
    
    // 执行器服务
    private final ExecutorService executorService = java.util.concurrent.Executors.newFixedThreadPool(
        Runtime.getRuntime().availableProcessors(),
        r -> {
            Thread t = new Thread(r, "PacketProcessor-Executor");
            t.setDaemon(true);
            return t;
        }
    );
    
    // 抓包回调接口
    public interface CaptureCallback {
        void onPacketCaptured(PacketInfo packetInfo);
        void onCaptureStarted();
        void onCapturePaused();
        void onCaptureResumed();
        void onCaptureStopped();
    }
    
    public PacketProcessor() throws SQLException {
        this.dbManager = new DatabaseManager();
        this.timeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss.SSSSSS");
        this.protocolStatistics = new ProtocolStatistics();
        this.streamTracker = new StreamTracker();
        this.flowGraphManager = new FlowGraphManager();
        
        // 从数据库加载现有的数据包计数
        try {
            int existingPacketCount = dbManager.getAllPackets().size();
            capturedPacketCount.set(existingPacketCount);
            System.out.println("从数据库加载现有数据包计数: " + existingPacketCount + " 个数据包");
            PacketLogger.logInfo("PacketProcessor initialized with existing packet count: " + existingPacketCount, "INITIALIZATION");
        } catch (SQLException e) {
            System.err.println("加载现有数据包计数时出错: " + e.getMessage());
            PacketLogger.logError("Failed to load existing packet count: " + e.getMessage(), "INITIALIZATION", e);
        }
    }
    
    public PacketProcessor(CaptureCallback callback) throws SQLException {
        this.dbManager = new DatabaseManager();
        this.timeFormatter = DateTimeFormatter.ofPattern("HH:mm:ss.SSSSSS");
        this.captureCallback = callback;
        this.protocolStatistics = new ProtocolStatistics();
        this.streamTracker = new StreamTracker();
        this.flowGraphManager = new FlowGraphManager();
        
        // 从数据库加载现有的数据包计数
        try {
            int existingPacketCount = dbManager.getAllPackets().size();
            capturedPacketCount.set(existingPacketCount);
            System.out.println("从数据库加载现有数据包计数: " + existingPacketCount + " 个数据包");
        } catch (SQLException e) {
            System.err.println("加载现有数据包计数时出错: " + e.getMessage());
        }
    }
    
    public void setCaptureCallback(CaptureCallback callback) {
        this.captureCallback = callback;
    }
    
    // 获取流量图管理器
    public FlowGraphManager getFlowGraphManager() {
        return flowGraphManager;
    }
    
    // 获取所有网卡设备
    public List<PcapNetworkInterface> getNetworkInterfaces() throws PcapNativeException {
        return Pcaps.findAllDevs();
    }
    
    // 开始网络抓包
    public void startCapture(String interfaceName, int packetCount) throws PcapNativeException, NotOpenException, SQLException {
        if (isCapturing) {
            throw new IllegalStateException("已经在抓包中，请先停止当前抓包");
        }
        
        // 清除之前的数据
        dbManager.clearPackets();
        capturedPacketCount.set(0);
        
        PacketLogger.logInfo("Starting capture on interface: " + interfaceName + " with packet count: " + packetCount, "CAPTURE_START");
        
        // 查找指定网卡
        PcapNetworkInterface device = null;
        List<PcapNetworkInterface> devices = Pcaps.findAllDevs();
        for (PcapNetworkInterface dev : devices) {
            if (dev.getName().equals(interfaceName)) {
                device = dev;
                break;
            }
        }
        
        if (device == null) {
            throw new PcapNativeException("找不到指定的网卡设备: " + interfaceName);
        }
        
        // 打开网卡设备
        captureHandle = device.openLive(65536, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 10);
        
        // 设置过滤器（可选）
        // captureHandle.setFilter("tcp", BpfProgram.BpfCompileMode.OPTIMIZE);
        
        isCapturing = true;
        
        // 通知回调
        if (captureCallback != null) {
            captureCallback.onCaptureStarted();
        }
        
        // 在新线程中开始抓包
        captureThread = Executors.newSingleThreadExecutor();
        captureThread.submit(() -> {
            try {
                if (packetCount > 0) {
                    // 抓取指定数量的数据包
                    captureHandle.loop(packetCount, new PacketListener() {
                        @Override
                        public void gotPacket(Packet packet) {
                            processCapturedPacket(packet);
                        }
                    });
                    stopCapture();
                } else {
                    // 持续抓取
                    captureHandle.loop(-1, new PacketListener() {
                        @Override
                        public void gotPacket(Packet packet) {
                            processCapturedPacket(packet);
                        }
                    });
                }
            } catch (InterruptedException e) {
                // 正常停止
            } catch (Exception e) {
                e.printStackTrace();
            }
        });
    }
    
    // 处理捕获到的数据包
    private synchronized void processCapturedPacket(Packet packet) {
        if (packet == null || packet.getRawData() == null) {
            PacketLogger.logWarning("Received null packet or packet with null raw data", "PACKET_PROCESSING");
            return;
        }
        
        // 创建PacketInfo并初始化追踪信息
        PacketInfo packetInfo = new PacketInfo();
        packetInfo.markAsProcessing(); // 标记为开始处理
        
        // 生成数据包编号
        int packetNumber = capturedPacketCount.incrementAndGet();
        packetInfo.setNumber(packetNumber);
        
        PacketLogger.logPacketTrace(packetNumber, "PACKET_CAPTURED", packetInfo.getTrackingInfo());
        PacketLogger.logInfo("Processing packet #" + packetNumber + " - Captured count: " + capturedPacketCount.get(), 
                           "PACKET_PROCESSING");
        
        // 设置数据包基本信息
        long timestamp = System.currentTimeMillis();
        String timeStr = java.time.LocalDateTime.now().format(timeFormatter);
        packetInfo.setTimestamp(timestamp);
        packetInfo.setTimeStr(timeStr);
        packetInfo.setRawData(packet.getRawData());
        packetInfo.setLength(packet.length());
        
        // 提交到线程池进行异步处理
        executorService.submit(() -> {
            PacketInfo parsedPacketInfo = null;
            try {
                // 获取解析后的完整数据包信息
                parsedPacketInfo = parsePacketOptimized(packetNumber, timestamp, timeStr, packet);
                
                // 添加数据包到流量图管理器
                if (flowGraphManager != null) {
                    flowGraphManager.addPacket(parsedPacketInfo);
                }
                
                // 立即通知UI更新，显示捕获的数据包
                if (captureCallback != null) {
                    captureCallback.onPacketCaptured(parsedPacketInfo);
                }
                
                // 将解析后的数据包添加到缓存
                if (!packetCache.offer(parsedPacketInfo)) { // 使用解析后的数据包对象
                    // 缓存已满，减少计数
                    int oldCount = capturedPacketCount.get();
                    capturedPacketCount.decrementAndGet();
                    int newCount = capturedPacketCount.get();
                    PacketLogger.logCountChange("capturedPacketCount", oldCount, newCount, "Cache full, packet dropped");
                    PacketLogger.logWarning("Packet cache full, dropping packet " + parsedPacketInfo.getNumber(), "CACHE_FULL");
                    
                    // 使用错误处理器记录
                    errorHandler.handleGeneralError(new Exception("Cache full"), "processCapturedPacket", 
                                                  "Packet " + parsedPacketInfo.getNumber());
                }
                
                PacketLogger.logPacketTrace(packetNumber, "PACKET_CACHED", parsedPacketInfo.getTrackingInfo());
                
                // 检查是否需要刷新缓存
                if (packetCache.size() >= CACHE_SIZE) {
                    flushCacheToDatabase();
                }
                
                // 标记处理完成
                parsedPacketInfo.markAsProcessed(); // 使用解析后的数据包对象
                PacketLogger.logPacketTrace(packetNumber, "PACKET_PROCESSED", parsedPacketInfo.getTrackingInfo());
                
            } catch (Exception e) {
                // 处理失败
                failedPacketCount.incrementAndGet();
                // 确保parsedPacketInfo不为null
                if (parsedPacketInfo != null) {
                    parsedPacketInfo.markAsFailed(e.getMessage()); // 添加错误消息参数
                    PacketLogger.logPacketTrace(packetNumber, "PACKET_FAILED", parsedPacketInfo.getTrackingInfo());
                } else {
                    // 如果parsedPacketInfo为null，使用原始的packetInfo
                    packetInfo.markAsFailed(e.getMessage());
                    PacketLogger.logPacketTrace(packetNumber, "PACKET_FAILED", packetInfo.getTrackingInfo());
                }
                PacketLogger.logError("Failed to process packet #" + packetNumber + ": " + e.getMessage(), 
                                   "PACKET_PROCESSING_ERROR", e);
            }
        });
    }
    
    // 将缓存中的数据批量写入数据库
    private synchronized void flushCacheToDatabase() {
        if (packetCache.isEmpty() || dbManager == null) {
            return;
        }
        
        PacketLogger.logConcurrentOperation("flushCacheToDatabase", Thread.currentThread().getName(), 
                                           "Starting cache flush with size: " + packetCache.size());
        
        try {
            java.util.List<PacketInfo> batchList = new java.util.ArrayList<>();
            PacketInfo packetInfo;
            
            // 从缓存中取出所有数据包
            while ((packetInfo = packetCache.poll()) != null) {
                batchList.add(packetInfo);
            }
            
            PacketLogger.logInfo("Cache flushed, processing " + batchList.size() + " packets", "CACHE_FLUSH_START");
            
            // 批量插入数据库（带异常处理）
            if (!batchList.isEmpty()) {
                int failedCount = 0;
                int duplicateCount = 0;
                int successCount = 0;
                
                // 使用事务性批量处理
                try {
                    // 开始事务
                    // dbManager.getConnection().setAutoCommit(false); // 删除无效的数据库连接访问
                    
                    for (PacketInfo pkt : batchList) {
                        try {
                            // 使用事务性插入方法
                            if (dbManager.insertPacketTransactional(pkt)) {
                                successCount++;
                                PacketLogger.logDatabaseOperation("TRANSACTIONAL_INSERT", pkt.getNumber(), true);
                                PacketLogger.logPacketTrace(pkt.getNumber(), "DATABASE_INSERT_SUCCESS", pkt.getTrackingInfo());
                            } else {
                                // 数据包已经存在，减少计数（避免重复计数）
                                int oldCount = capturedPacketCount.get();
                                capturedPacketCount.decrementAndGet();
                                int newCount = capturedPacketCount.get();
                                duplicateCount++;
                                PacketLogger.logDatabaseOperation("TRANSACTIONAL_INSERT", pkt.getNumber(), false);
                                PacketLogger.logCountChange("capturedPacketCount", oldCount, newCount, "Duplicate packet skipped");
                                PacketLogger.logWarning("Packet " + pkt.getNumber() + " already exists in database", "DUPLICATE_PACKET");
                            }
                        } catch (SQLException e) {
                            // 使用错误处理器处理数据库错误
                            errorHandler.handleDatabaseError(e, "insertPacketTransactional", pkt, 
                                                           capturedPacketCount, "capturedPacketCount");
                            failedCount++;
                        }
                    }
                    PacketLogger.logInfo("Transaction committed for batch of " + batchList.size() + " packets", "TRANSACTION_COMMIT");
                    // dbManager.getConnection().commit(); // 删除无效的数据库连接访问
                    // dbManager.getConnection().commit(); // 删除无效的数据库连接访问
                    
                } catch (Exception e) {
                    // 事务回滚
                    // 使用错误处理器处理一般错误
                    errorHandler.handleGeneralError(e, "flushCacheToDatabase", "Cache size: " + batchList.size());
                    
                    // 标记所有数据包为失败
                    failedCount = batchList.size();
                    successCount = 0;
                    duplicateCount = 0;
                } finally {
                    // 恢复自动提交
                    // 注意：DatabaseManager类没有getConnection()方法，自动提交由DatabaseManager内部处理
                    try {
                        // dbManager.getConnection().setAutoCommit(true); // 删除无效的数据库连接访问
                    } catch (Exception autoCommitEx) {
                        errorHandler.handleGeneralError(autoCommitEx, "restore auto-commit", null);
                    }
                }
                
                PacketLogger.logInfo("Cache flush completed - Success: " + successCount + ", Duplicates: " + duplicateCount + ", Failed: " + failedCount, 
                                   "CACHE_FLUSH_COMPLETED");
                
                if (successCount > 0) {
                    System.out.println("缓存已刷新到数据库，成功处理了 " + successCount + " 个数据包");
                }
                if (failedCount > 0) {
                    System.err.println("有 " + failedCount + " 个数据包插入数据库失败");
                }
                if (duplicateCount > 0) {
                    System.err.println("有 " + duplicateCount + " 个重复数据包被跳过");
                }
                
                // 验证数据库一致性
                try {
                    boolean consistent = dbManager.verifyBatchConsistency();
                    if (consistent) {
                        PacketLogger.logInfo("Database consistency verified after cache flush", "DATABASE_CONSISTENCY_VERIFIED");
                    } else {
                        PacketLogger.logWarning("Database consistency issue detected after cache flush", "DATABASE_CONSISTENCY_ISSUE");
                    }
                } catch (SQLException e) {
                    errorHandler.handleDatabaseError(e, "verifyBatchConsistency", null, null, null);
                }
            }
        } catch (Exception e) {
            System.err.println("刷新缓存到数据库时出错: " + e.getMessage());
            errorHandler.handleGeneralError(e, "flushCacheToDatabase", "Cache size: " + packetCache.size());
        }
    }
    
    // 暂停网络抓包
    public void pauseCapture() {
        if (!isCapturing || isPaused) {
            return;
        }
        
        try {
            if (captureHandle != null) {
                captureHandle.breakLoop();
            }
            
            isPaused = true;
            
            // 通知回调
            if (captureCallback != null) {
                captureCallback.onCapturePaused();
            }
            
            System.out.println("抓包已暂停");
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
    
    // 恢复网络抓包
    public void resumeCapture() {
        if (!isCapturing || !isPaused) {
            return;
        }
        
        try {
            isPaused = false;
            
            // 在新线程中恢复抓包
            captureThread = Executors.newSingleThreadExecutor();
            captureThread.submit(() -> {
                try {
                    // 恢复抓包循环
                    captureHandle.loop(-1, new PacketListener() {
                        @Override
                        public void gotPacket(Packet packet) {
                            processCapturedPacket(packet);
                        }
                    });
                } catch (InterruptedException e) {
                    // 正常停止
                } catch (Exception e) {
                    e.printStackTrace();
                }
            });
            
            // 通知回调
            if (captureCallback != null) {
                captureCallback.onCaptureResumed();
            }
            
            System.out.println("抓包已恢复");
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
    
    // 停止网络抓包
    public void stopCapture() {
        if (!isCapturing) {
            return;
        }
        
        PacketLogger.logInfo("Stopping capture", "CAPTURE_STOP");
        
        try {
            if (captureHandle != null) {
                captureHandle.breakLoop();
                captureHandle.close();
                captureHandle = null;
            }
            
            if (captureThread != null) {
                captureThread.shutdown();
                captureThread = null;
            }
            
            // 等待线程池中的任务完成
            packetProcessingPool.shutdown();
            if (!packetProcessingPool.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS)) {
                packetProcessingPool.shutdownNow();
            }
            
            // 刷新缓存到数据库
            flushCacheToDatabase();
            // 完成批量插入
            dbManager.finishBatch();
            
            isCapturing = false;
            isPaused = false;
            
            // 验证数据包计数一致性
            try {
                int memoryCount = capturedPacketCount.get();
                int dbCount = dbManager.getAllPackets().size();
                
                System.out.println("抓包已停止，内存计数: " + memoryCount + " 个数据包");
                System.out.println("数据库记录: " + dbCount + " 个数据包");
                
                PacketLogger.logCountChange("FINAL_MEMORY_COUNT", 0, memoryCount, "Final memory count");
                PacketLogger.logCountChange("FINAL_DB_COUNT", 0, dbCount, "Final database count");
                
                if (memoryCount != dbCount) {
                    int difference = Math.abs(memoryCount - dbCount);
                    System.out.println("警告: 内存计数(" + memoryCount + ")与数据库记录(" + dbCount + ")不一致");
                    System.out.println("差异: " + difference + " 个数据包");
                    PacketLogger.logWarning("Count mismatch detected - Memory: " + memoryCount + ", DB: " + dbCount + ", Difference: " + difference, 
                                          "COUNT_MISMATCH");
                } else {
                    System.out.println("✓ 数据包计数一致，共捕获 " + memoryCount + " 个数据包");
                    PacketLogger.logInfo("Count verification successful - Memory: " + memoryCount + ", DB: " + dbCount, "COUNT_VERIFICATION_SUCCESS");
                }
            } catch (SQLException e) {
                System.err.println("验证数据包计数时发生错误: " + e.getMessage());
                System.out.println("抓包已停止，共捕获 " + capturedPacketCount.get() + " 个数据包");
                PacketLogger.logError("Error verifying packet count: " + e.getMessage(), "COUNT_VERIFICATION", e);
            }
            
            // 通知回调
            if (captureCallback != null) {
                captureCallback.onCaptureStopped();
            }
        } catch (Exception e) {
            e.printStackTrace();
            PacketLogger.logError("Error stopping capture: " + e.getMessage(), "CAPTURE_STOP", e);
        }
    }
    
    // 检查是否正在抓包
    public boolean isCapturing() {
        return isCapturing;
    }
    
    // 检查是否已暂停
    public boolean isPaused() {
        return isPaused;
    }
    
    // 获取协议统计信息
    public ProtocolStatistics getProtocolStatistics() {
        return protocolStatistics;
    }
    
    // 清空协议统计信息
    public void clearProtocolStatistics() {
        protocolStatistics.clear();
    }
    
    // 获取数据库中的数据包数量
    public int getDatabasePacketCount() {
        try {
            // 直接查询数据库中的实际记录数，避免加载所有数据包到内存
            return dbManager.getPacketCount();
        } catch (SQLException e) {
            System.err.println("获取数据库数据包数量时发生错误: " + e.getMessage());
            return 0;
        }
    }
    
    // 获取内存中的数据包数量（实际解析的数据包数量）
    public int getMemoryPacketCount() {
        return capturedPacketCount.get();
    }
    
    public void processPcapFile(File file) throws PcapNativeException, IOException, NotOpenException, SQLException {
        // 检查文件是否存在
        if (!file.exists()) {
            throw new IOException("文件不存在: " + file.getAbsolutePath());
        }
        
        // 检查文件扩展名以提供更好的错误信息
        String fileName = file.getName().toLowerCase();
        if (!fileName.endsWith(".pcap") && !fileName.endsWith(".cap") && !fileName.endsWith(".pcapng")) {
            throw new IOException("不支持的文件格式，请选择.pcap、.cap或.pcapng文件");
        }
        
        // 清除之前的数据并重置内存计数
        dbManager.clearPackets();
        capturedPacketCount.set(0); // 重置内存计数
        protocolStatistics.clear(); // 清空协议统计
        
        System.out.println("已清空数据库和重置内存计数，准备处理新文件");
        
        // 根据文件格式选择合适的解析器
        if (fileName.endsWith(".pcapng")) {
            // 使用jnetpcap库处理pcapng文件
            processPcapngFileWithJnetpcap(file);
        } else {
            // 使用pcap4j库处理pcap文件
            processPcapFileWithPcap4j(file);
        }
    }
    
    private void processPcapFileWithPcap4j(File file) throws PcapNativeException, IOException, NotOpenException, SQLException {
        PcapHandle handle = null;
        try {
            // 首先检查文件是否存在和可读
            if (!file.exists()) {
                throw new IOException("文件不存在: " + file.getAbsolutePath());
            }
            if (!file.canRead()) {
                throw new IOException("文件不可读: " + file.getAbsolutePath());
            }
            if (file.length() == 0) {
                throw new IOException("文件为空: " + file.getAbsolutePath());
            }
            
            System.out.println("开始解析pcap文件: " + file.getName());
            System.out.println("文件大小: " + file.length() + " 字节");
            
            // 尝试打开pcap文件
            handle = Pcaps.openOffline(file.getAbsolutePath());
            
            Packet packet;
            
            // 循环读取数据包
            while ((packet = handle.getNextPacket()) != null) {
                // 获取数据包的时间戳（使用文件中的原始时间戳）
                long timestamp = handle.getTimestamp().getTime();
                String timeStr = formatTimestamp(timestamp);
                
                // 验证数据包有效性
                if (!isValidPacket(packet)) {
                    invalidPacketCount.incrementAndGet();
                    continue;
                }
                
                // 解析数据包（使用优化版本）
                PacketInfo packetInfo = parsePacketOptimized(0, timestamp, timeStr, packet);
                
                // 验证解析结果
                if (!isValidPacketInfo(packetInfo)) {
                    invalidPacketCount.incrementAndGet();
                    continue;
                }
                
                // 只有有效数据包才增加计数
                int currentPacketCount = capturedPacketCount.incrementAndGet();
                
                // 更新数据包编号
                packetInfo.setNumber(currentPacketCount);
                
                // 保存原始数据包字节数据
                packetInfo.setRawData(packet.getRawData());
                
                // 存储到数据库（带异常处理）
                try {
                    dbManager.insertPacket(packetInfo);
                } catch (SQLException e) {
                    // 数据库插入失败，需要减少计数并记录错误
                    capturedPacketCount.decrementAndGet();
                    failedPacketCount.incrementAndGet();
                    System.err.println("数据包 " + currentPacketCount + " 插入数据库失败: " + e.getMessage());
                    continue; // 跳过这个数据包
                }
                
                // 每100个包输出一次进度
                if (currentPacketCount % 100 == 0) {
                    System.out.println("已处理 " + currentPacketCount + " 个数据包");
                }
            }
            
            // 验证数据包计数一致性
            try {
                int memoryCount = capturedPacketCount.get();
                int dbCount = dbManager.getAllPackets().size();
                
                System.out.println("pcap文件解析完成，内存计数: " + memoryCount + " 个数据包");
                System.out.println("数据库记录: " + dbCount + " 个数据包");
                
                if (memoryCount != dbCount) {
                    System.out.println("警告: 内存计数(" + memoryCount + ")与数据库记录(" + dbCount + ")不一致");
                    System.out.println("差异: " + Math.abs(memoryCount - dbCount) + " 个数据包");
                } else {
                    System.out.println("✓ 数据包计数一致，共处理 " + memoryCount + " 个数据包");
                }
            } catch (SQLException e) {
                System.err.println("验证数据包计数时发生错误: " + e.getMessage());
                System.out.println("pcap文件解析完成，共处理 " + capturedPacketCount.get() + " 个数据包");
            }
            
        } catch (PcapNativeException e) {
            // 提供更详细的错误信息
            String errorMsg = "pcap文件解析失败: " + e.getMessage();
            System.err.println(errorMsg);
            e.printStackTrace();
            throw new PcapNativeException(errorMsg);
        } catch (Exception e) {
            // 提供更详细的错误信息
            String errorMsg = "解析pcap文件时发生错误: " + e.getMessage();
            System.err.println(errorMsg);
            e.printStackTrace();
            throw new IOException(errorMsg, e);
        } finally {
            if (handle != null) {
                try {
                    handle.close();
                } catch (Exception e) {
                    System.err.println("关闭pcap文件句柄时发生错误: " + e.getMessage());
                }
            }
        }
    }
    
    private void processPcapngFileWithJnetpcap(File file) throws IOException, SQLException {
         // 跨平台兼容的pcapng文件处理方案
         File tempPcapFile = null;
         
         System.out.println("=== 开始处理pcapng文件: " + file.getName() + " ===");
         System.out.println("文件路径: " + file.getAbsolutePath());
         System.out.println("文件大小: " + file.length() + " 字节");
         System.out.println("操作系统: " + System.getProperty("os.name"));
         
         // 保存当前计数状态，防止重复计数
         int originalCount = capturedPacketCount.get();
         int originalInvalidCount = invalidPacketCount.get();
         int originalFailedCount = failedPacketCount.get();
         
         // 首先尝试直接使用pcap4j解析pcapng文件（跨平台兼容方案）
         System.out.println("\n1. 尝试直接解析pcapng文件...");
         try {
             processPcapFileWithPcap4j(file);
             System.out.println("✓ pcapng文件直接解析成功");
             return;
         } catch (Exception e) {
             System.out.println("✗ 直接解析pcapng文件失败: " + e.getMessage());
             
             // 直接解析失败，重置计数到原始状态，避免重复计数
             capturedPacketCount.set(originalCount);
             invalidPacketCount.set(originalInvalidCount);
             failedPacketCount.set(originalFailedCount);
             System.out.println("已重置计数到原始状态，准备尝试转换方案...");
         }
         
         // 如果直接解析失败，尝试使用系统工具转换（跨平台兼容）
         System.out.println("\n2. 尝试使用Wireshark工具转换pcapng文件...");
         try {
             // 创建临时文件
             tempPcapFile = File.createTempFile("converted", ".pcap");
             tempPcapFile.deleteOnExit();
             System.out.println("临时文件路径: " + tempPcapFile.getAbsolutePath());
             
             // 跨平台兼容的命令执行：优先使用editcap，如果不可用则尝试tshark
             String[] command;
             if (System.getProperty("os.name").toLowerCase().contains("windows")) {
                 // Windows系统：尝试Wireshark安装路径中的工具
                 String[] possiblePaths = {
                     "C:\\Program Files\\Wireshark\\editcap.exe",
                     "C:\\Program Files (x86)\\Wireshark\\editcap.exe",
                     "editcap"  // 如果已在PATH中
                 };
                 
                 // 检查哪个路径可用
                 String editcapPath = null;
                 for (String path : possiblePaths) {
                     File toolFile = new File(path);
                     if (toolFile.exists()) {
                         editcapPath = path;
                         System.out.println("找到editcap工具: " + path);
                         break;
                     } else if (path.equals("editcap")) {
                         // 检查是否在PATH中
                         try {
                             ProcessBuilder pb = new ProcessBuilder("where", "editcap");
                             Process process = pb.start();
                             int exitCode = process.waitFor();
                             if (exitCode == 0) {
                                 editcapPath = path;
                                 System.out.println("editcap在PATH中找到");
                                 break;
                             }
                         } catch (Exception e) {
                             System.out.println("检查PATH中的editcap失败: " + e.getMessage());
                         }
                     }
                 }
                 
                 if (editcapPath != null) {
                     command = new String[]{editcapPath, "-F", "pcap", 
                             file.getAbsolutePath(), tempPcapFile.getAbsolutePath()};
                 } else {
                     // 如果editcap不可用，尝试tshark
                     String[] tsharkPaths = {
                         "C:\\Program Files\\Wireshark\\tshark.exe",
                         "C:\\Program Files (x86)\\Wireshark\\tshark.exe",
                         "tshark"  // 如果已在PATH中
                     };
                     
                     String tsharkPath = null;
                     for (String path : tsharkPaths) {
                         File toolFile = new File(path);
                         if (toolFile.exists()) {
                             tsharkPath = path;
                             System.out.println("找到tshark工具: " + path);
                             break;
                         } else if (path.equals("tshark")) {
                             // 检查是否在PATH中
                             try {
                                 ProcessBuilder pb = new ProcessBuilder("where", "tshark");
                                 Process process = pb.start();
                                 int exitCode = process.waitFor();
                                 if (exitCode == 0) {
                                     tsharkPath = path;
                                     System.out.println("tshark在PATH中找到");
                                     break;
                                 }
                             } catch (Exception e) {
                                 System.out.println("检查PATH中的tshark失败: " + e.getMessage());
                             }
                         }
                     }
                     
                     if (tsharkPath != null) {
                         command = new String[]{tsharkPath, "-F", "pcap", "-r", 
                                 file.getAbsolutePath(), "-w", tempPcapFile.getAbsolutePath()};
                     } else {
                         throw new IOException("未找到Wireshark工具（editcap或tshark）");
                     }
                 }
             } else {
                 // Linux/Unix系统：优先尝试tshark，如果失败则尝试editcap
                 command = new String[]{"tshark", "-F", "pcap", "-r", 
                         file.getAbsolutePath(), "-w", tempPcapFile.getAbsolutePath()};
             }
             
             System.out.println("开始转换pcapng文件为pcap格式...");
             System.out.println("使用命令: " + String.join(" ", command));
             
             // 执行转换命令
             ProcessBuilder pb = new ProcessBuilder(command);
             pb.redirectErrorStream(true);
             System.out.println("启动转换进程...");
             Process process = pb.start();
             
             // 读取命令输出以获取更多调试信息
             BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()));
             StringBuilder output = new StringBuilder();
             String line;
             System.out.println("读取工具输出...");
             while ((line = reader.readLine()) != null) {
                 System.out.println("工具输出: " + line);
                 output.append(line).append("\n");
             }
             
             int exitCode = process.waitFor();
             System.out.println("转换进程退出码: " + exitCode);
             
             if (exitCode == 0) {
                 System.out.println("✓ pcapng文件转换完成，开始解析pcap文件");
                 processPcapFileWithPcap4j(tempPcapFile);
                 return;
             } else {
                 throw new IOException("转换命令执行失败，退出码: " + exitCode + "\n输出: " + output.toString());
             }
         } catch (Exception e) {
             System.out.println("✗ 系统转换工具不可用: " + e.getMessage());
             e.printStackTrace();
         }
         
         // 如果所有方案都失败，提供清晰的错误信息
         System.out.println("\n=== pcapng文件处理失败总结 ===");
         System.out.println("所有转换方案都失败了。");
         throw new IOException("无法解析pcapng文件。请确保：\n" +
                 "1. 安装Wireshark（包含editcap/tshark工具）\n" +
                 "2. 或者使用标准的pcap格式文件\n" +
                 "3. 检查文件是否损坏或格式不受支持");
     }
    // 优化版数据包解析方法 - 减少字符串构建开销
    private PacketInfo parsePacketOptimized(int packetNumber, long timestamp, String timeStr, Packet packet) {
        PacketInfo packetInfo = new PacketInfo();
        packetInfo.setNumber(packetNumber);
        packetInfo.setTimestamp(timestamp);
        packetInfo.setTimeStr(timeStr);
        packetInfo.setLength(packet.length());
        
        // 默认协议信息
        String source = "-";
        String destination = "-";
        String protocol = "-";
        String info = "";
        
        // 生成树形结构格式的详细信息
        StringBuilder details = new StringBuilder(300); // 预分配容量
        details.append("帧 ").append(packetNumber).append(": ").append(packet.length()).append(" 字节在线 (").append(packet.length() * 8).append(" 位), 捕获 ").append(packet.length()).append(" 字节 (").append(packet.length() * 8).append(" 位)\n");
        
        // 链路层信息
        if (packet.contains(EthernetPacket.class)) {
            EthernetPacket ethPacket = packet.get(EthernetPacket.class);
            EthernetPacket.EthernetHeader ethHeader = ethPacket.getHeader();
            
            String srcMac = ethHeader.getSrcAddr().toString();
            String dstMac = ethHeader.getDstAddr().toString();
            String srcMacName = getMacVendorName(srcMac);
            String dstMacName = getMacVendorName(dstMac);
            
            details.append("├─ 以太网 II, 源: ").append(srcMacName).append("_")
                   .append(srcMac.substring(9)).append(" (").append(srcMac).append("), 目标: ")
                   .append(dstMacName).append("_")
                   .append(dstMac.substring(9)).append(" (").append(dstMac).append(")\n");
            details.append("│  ├─ 目标地址: ").append(dstMacName).append("_")
                   .append(dstMac.substring(9)).append(" (").append(dstMac).append(")\n");
            details.append("│  ├─ 源地址: ").append(srcMacName).append("_")
                   .append(srcMac.substring(9)).append(" (").append(srcMac).append(")\n");
            details.append("│  └─ 类型: IPv4 (0x0800)\n");
            
            // 检查是否为ARP数据包
            if (packet.contains(ArpPacket.class)) {
                ArpPacket arpPacket = packet.get(ArpPacket.class);
                ArpPacket.ArpHeader arpHeader = arpPacket.getHeader();
                
                protocol = "ARP";
                source = arpHeader.getSrcProtocolAddr().getHostAddress();
                destination = arpHeader.getDstProtocolAddr().getHostAddress();
                
                String opType = arpHeader.getOperation().toString().contains("REQUEST") ? "Request" : "Reply";
                info = opType + " for " + destination;
                
                details.append("├─ 地址解析协议, ").append(opType).append("\n");
                
            } else if (packet.contains(IpV4Packet.class)) {
                IpV4Packet ipPacket = packet.get(IpV4Packet.class);
                IpV4Packet.IpV4Header ipHeader = ipPacket.getHeader();
                
                source = ipHeader.getSrcAddr().getHostAddress();
                destination = ipHeader.getDstAddr().getHostAddress();
                int protocolNum = ipHeader.getProtocol().value();
                protocol = getProtocolName(protocolNum);
                
                details.append("├─ 互联网协议版本 4, 源: ").append(source).append(", 目标: ").append(destination).append("\n");
                details.append("│  ├─ 0100 .... = 版本: 4\n");
                details.append("│  ├─ .... 0101 = 头部长度: 20 字节 (5)\n");
                details.append("│  ├─ 区分服务字段: 0x00 (DSCP: CS0, ECN: 非ECT)\n");
                details.append("│  ├─ 总长度: ").append(ipHeader.getTotalLength()).append("\n");
                details.append("│  ├─ 标识: 0x").append(String.format("%04x", ipHeader.getIdentification())).append(" (")
                       .append(ipHeader.getIdentification()).append(")\n");
                details.append("│  ├─ 标志: 0x").append(String.format("%04x", ipHeader.getDontFragmentFlag() ? 0x4000 : 0x2000))
                       .append(", ").append(ipHeader.getDontFragmentFlag() ? "不分片" : "分片")
                       .append("\n");
                details.append("│  ├─ ...0 0000 0000 0000 = 分片偏移: 0\n");
                details.append("│  ├─ 生存时间: ").append(ipHeader.getTtl()).append("\n");
                details.append("│  ├─ 协议: ").append(protocol).append(" (").append(protocolNum).append(")\n");
                details.append("│  ├─ 头部校验和: 0x").append(String.format("%04x", ipHeader.getHeaderChecksum())).append(" [验证已禁用]\n");
                details.append("│  ├─ 源地址: ").append(source).append("\n");
                details.append("│  └─ 目标地址: ").append(destination).append("\n");
                
                // 传输层信息
                if (packet.contains(TcpPacket.class)) {
                    TcpPacket tcpPacket = packet.get(TcpPacket.class);
                    TcpPacket.TcpHeader tcpHeader = tcpPacket.getHeader();
                    
                    int srcPort = tcpHeader.getSrcPort().valueAsInt();
                    int dstPort = tcpHeader.getDstPort().valueAsInt();
                    
                    source = source + ":" + srcPort;
                    destination = destination + ":" + dstPort;
                    protocol = "TCP";
                    
                    // 设置TCP标志位
                    packetInfo.setAckFlag(tcpHeader.getAck());
                    packetInfo.setSynFlag(tcpHeader.getSyn());
                    packetInfo.setFinFlag(tcpHeader.getFin());
                    packetInfo.setRstFlag(tcpHeader.getRst());
                    packetInfo.setPshFlag(tcpHeader.getPsh());
                    packetInfo.setUrgFlag(tcpHeader.getUrg());
                    
                    // 构建信息字符串，包含TCP标志位
                    StringBuilder infoBuilder = new StringBuilder();
                    infoBuilder.append(srcPort).append(" → ").append(dstPort);
                    
                    // 添加TCP标志位信息
                    String flagsString = packetInfo.getTcpFlagsString();
                    if (!flagsString.isEmpty()) {
                        infoBuilder.append(" ").append(flagsString);
                    }
                    
                    // 尝试解析应用层协议
                    String appLayerInfo = parseApplicationLayer(packet, srcPort, dstPort, packetInfo);
                    if (!appLayerInfo.isEmpty()) {
                        infoBuilder.append(" ").append(appLayerInfo);
                    }
                    
                    info = infoBuilder.toString();
                    
                    details.append("├─ 传输控制协议, 源端口: ").append(srcPort).append(", 目标端口: ").append(dstPort).append("\n");
                    details.append("│  ├─ 源端口: ").append(srcPort).append("\n");
                    details.append("│  ├─ 目标端口: ").append(dstPort).append("\n");
                    details.append("│  ├─ 序列号: ").append(tcpHeader.getSequenceNumber()).append("\n");
                    details.append("│  ├─ 确认号: ").append(tcpHeader.getAcknowledgmentNumber()).append("\n");
                    details.append("│  ├─ 头部长度: ").append(tcpHeader.getDataOffset()).append(" 字节\n");
                    details.append("│  ├─ 标志: 0x").append(String.format("%02x", getTcpFlags(tcpHeader))).append("\n");
                    details.append("│  ├─ 窗口大小: ").append(tcpHeader.getWindow()).append("\n");
                    details.append("│  ├─ 校验和: 0x").append(String.format("%04x", tcpHeader.getChecksum())).append(" [未验证]\n");
                    details.append("│  └─ 紧急指针: ").append(tcpHeader.getUrgentPointer()).append("\n");
                    
                } else if (packet.contains(UdpPacket.class)) {
                    UdpPacket udpPacket = packet.get(UdpPacket.class);
                    UdpPacket.UdpHeader udpHeader = udpPacket.getHeader();
                    
                    int srcPort = udpHeader.getSrcPort().valueAsInt();
                    int dstPort = udpHeader.getDstPort().valueAsInt();
                    
                    source = source + ":" + srcPort;
                    destination = destination + ":" + dstPort;
                    protocol = "UDP";
                    info = srcPort + " → " + dstPort;
                    
                    details.append("├─ 用户数据报协议, 源端口: ").append(srcPort).append(", 目标端口: ").append(dstPort).append("\n");
                    details.append("│  ├─ 源端口: ").append(srcPort).append("\n");
                    details.append("│  ├─ 目标端口: ").append(dstPort).append("\n");
                    details.append("│  ├─ 长度: ").append(udpHeader.getLength()).append("\n");
                    details.append("│  └─ 校验和: 0x").append(String.format("%04x", udpHeader.getChecksum())).append(" [未验证]\n");
                    
                    // DNS协议处理
                    if ((srcPort == 53 || dstPort == 53) && packet.contains(DnsPacket.class)) {
                        protocol = "DNS";
                        DnsPacket dnsPacket = packet.get(DnsPacket.class);
                        DnsPacket.DnsHeader dnsHeader = dnsPacket.getHeader();
                        
                        details.append("└─ 域名系统 (").append(dnsHeader.isResponse() ? "响应" : "查询").append(")\n");
                        details.append("    ├─ 事务ID: 0x").append(String.format("%04x", dnsHeader.getId())).append("\n");
                        details.append("    ├─ 标志: 0x").append(String.format("%04x", getDnsFlags(dnsHeader)))
                               .append(" ").append(dnsHeader.isResponse() ? "标准响应" : "标准查询").append("\n");
                        details.append("    ├─ 问题数: ").append(dnsHeader.getQdCount()).append("\n");
                        details.append("    ├─ 回答资源记录数: ").append(dnsHeader.getAnCount()).append("\n");
                        details.append("    ├─ 权威资源记录数: ").append(dnsHeader.getNsCount()).append("\n");
                        details.append("    ├─ 附加资源记录数: ").append(dnsHeader.getArCount()).append("\n");
                        
                        // 提取实际的DNS域名信息
                        String extractedDomain = extractDnsDomain(dnsPacket);
                        if (!extractedDomain.isEmpty()) {
                            details.append("    └─ 查询\n");
                            details.append("       └─ ").append(extractedDomain).append(": 类型 A, 类别 IN\n");
                            
                            // 设置域名信息到PacketInfo
                            packetInfo.setDomainName(extractedDomain);
                            if (dnsHeader.isResponse()) {
                                packetInfo.setResponseDomain(extractedDomain);
                                info = "Response for " + extractedDomain;
                            } else {
                                packetInfo.setQueryDomain(extractedDomain);
                                info = "Query for " + extractedDomain;
                            }
                        } else {
                            details.append("    └─ 查询\n");
                            details.append("       └─ 未知域名: 类型 A, 类别 IN\n");
                            info = dnsHeader.isResponse() ? "Response" : "Query";
                        }
                    }
                } else if (packet.contains(IcmpV4CommonPacket.class)) {
                    protocol = "ICMP";
                    info = "Echo Request/Reply";
                    details.append("├─ 互联网控制消息协议\n");
                }
            }
        }
        
        // 设置基本信息
        packetInfo.setSource(source);
        packetInfo.setDestination(destination);
        packetInfo.setProtocol(protocol);
        packetInfo.setInfo(info);
        
        // 添加应用层信息到详细信息
        if (!packetInfo.getApplicationProtocol().isEmpty()) {
            details.append("└─ 应用层协议: ").append(packetInfo.getApplicationProtocol()).append("\n");
            if (!packetInfo.getApplicationInfo().isEmpty()) {
                details.append("    └─ 详细信息: ").append(packetInfo.getApplicationInfo()).append("\n");
            }
        }
        
        packetInfo.setDetails(details.toString());
        
        // 如果没有识别到具体协议，但包含以太网帧，则使用MAC地址作为基本信息
        if (packet.contains(EthernetPacket.class) && protocol.equals("-")) {
            EthernetPacket ethPacket = packet.get(EthernetPacket.class);
            EthernetPacket.EthernetHeader ethHeader = ethPacket.getHeader();
            
            String srcMac = ethHeader.getSrcAddr().toString();
            String dstMac = ethHeader.getDstAddr().toString();
            
            // 使用MAC地址作为源和目标地址
            if (source.equals("-")) {
                packetInfo.setSource(srcMac);
            }
            if (destination.equals("-")) {
                packetInfo.setDestination(dstMac);
            }
            if (protocol.equals("-")) {
                packetInfo.setProtocol("ETHERNET");
            }
            if (info.isEmpty()) {
                packetInfo.setInfo("以太网帧");
            }
        }
        
        // 更新协议统计信息
        if (!protocol.equals("-")) {
            protocolStatistics.addPacket(packetInfo);
        }
        
        // 跟踪TCP/UDP流
        if (protocol.equals("TCP") || protocol.equals("UDP")) {
            streamTracker.addPacket(packetInfo);
        }
                
        // 保存原始数据包字节数据
        packetInfo.setRawData(packet.getRawData());
        
        return packetInfo;
    }
    
    // 辅助方法：获取MAC地址厂商名称
    private String getMacVendorName(String mac) {
        if (mac.startsWith("00:50:56") || mac.startsWith("00:0c:29")) {
            return "VMware";
        } else if (mac.startsWith("08:00:27") || mac.startsWith("0a:00:27")) {
            return "VirtualBox";
        } else if (mac.startsWith("52:54:00")) {
            return "QEMU";
        } else if (mac.startsWith("00:1b:21") || mac.startsWith("00:1c:14")) {
            return "IntelCor";
        } else if (mac.startsWith("00:17:f2") || mac.startsWith("00:1e:4f")) {
            return "Dell";
        } else if (mac.startsWith("00:25:bc") || mac.startsWith("00:26:bb")) {
            return "Apple";
        } else if (mac.startsWith("00:0d:3a") || mac.startsWith("00:15:5d")) {
            return "Microsoft";
        } else if (mac.startsWith("00:1a:92") || mac.startsWith("00:1f:3b")) {
            return "Realtek";
        } else if (mac.startsWith("00:19:b9") || mac.startsWith("00:1f:f3")) {
            return "Broadcom";
        }
        return "Unknown";
    }
    
    // 辅助方法：获取协议名称
    private String getProtocolName(int protocolNum) {
        switch (protocolNum) {
            case 1: return "ICMP";
            case 6: return "TCP";
            case 17: return "UDP";
            case 2: return "IGMP";
            case 47: return "GRE";
            case 50: return "ESP";
            case 51: return "AH";
            case 89: return "OSPF";
            default: return "Unknown";
        }
    }
    
    // 辅助方法：获取TCP标志位
    private int getTcpFlags(TcpPacket.TcpHeader tcpHeader) {
        int flags = 0;
        if (tcpHeader.getUrg()) flags |= 0x20;
        if (tcpHeader.getAck()) flags |= 0x10;
        if (tcpHeader.getPsh()) flags |= 0x08;
        if (tcpHeader.getRst()) flags |= 0x04;
        if (tcpHeader.getSyn()) flags |= 0x02;
        if (tcpHeader.getFin()) flags |= 0x01;
        return flags;
    }
    
    // 辅助方法：获取DNS标志位
    private int getDnsFlags(DnsPacket.DnsHeader dnsHeader) {
        int flags = 0;
        if (dnsHeader.isResponse()) flags |= 0x8000;
        if (dnsHeader.isAuthoritativeAnswer()) flags |= 0x0400;
        if (dnsHeader.isTruncated()) flags |= 0x0200;
        if (dnsHeader.isRecursionDesired()) flags |= 0x0100;
        if (dnsHeader.isRecursionAvailable()) flags |= 0x0080;
        return flags;
    }
    
    // 辅助方法：从DNS数据包中提取域名
    private String extractDnsDomain(DnsPacket dnsPacket) {
        try {
            // 使用更简单的方法：从DNS数据包的原始字节中提取域名
            // 首先检查是否有查询部分
            DnsPacket.DnsHeader dnsHeader = dnsPacket.getHeader();
            if (dnsHeader.getQdCount() > 0) {
                // 尝试从DNS数据包的原始数据中提取域名
                byte[] rawData = dnsPacket.getRawData();
                if (rawData != null && rawData.length > 12) { // DNS头部至少12字节
                    // DNS头部之后是查询部分，跳过12字节的头部
                    int pos = 12;
                    
                    // 提取查询名称（域名）
                    StringBuilder domain = new StringBuilder();
                    while (pos < rawData.length && rawData[pos] != 0) {
                        int labelLength = rawData[pos] & 0xFF;
                        if (labelLength == 0 || pos + labelLength >= rawData.length) {
                            break;
                        }
                        
                        if (domain.length() > 0) {
                            domain.append(".");
                        }
                        
                        domain.append(new String(rawData, pos + 1, labelLength));
                        pos += labelLength + 1;
                    }
                    
                    if (domain.length() > 0) {
                        return domain.toString();
                    }
                }
            }
        } catch (Exception e) {
            // 忽略解析错误
        }
        
        return "";
    }
    
    // 解析应用层协议
    private String parseApplicationLayer(Packet packet, int srcPort, int dstPort, PacketInfo packetInfo) {
        StringBuilder appInfo = new StringBuilder();
        String protocol = "";
        String details = "";
        
        // HTTP/HTTPS协议检测
        if (srcPort == 80 || dstPort == 80) {
            protocol = "HTTP";
            appInfo.append("[HTTP]");
            // 尝试解析HTTP头部
            try {
                if (packet.contains(TcpPacket.class)) {
                    TcpPacket tcpPacket = packet.get(TcpPacket.class);
                    byte[] payload = tcpPacket.getPayload() != null ? tcpPacket.getPayload().getRawData() : null;
                    if (payload != null && payload.length > 0) {
                        String payloadStr = new String(payload, 0, Math.min(payload.length, 200));
                        if (payloadStr.startsWith("GET ") || payloadStr.startsWith("POST ") || 
                            payloadStr.startsWith("PUT ") || payloadStr.startsWith("DELETE ") ||
                            payloadStr.startsWith("HEAD ") || payloadStr.startsWith("OPTIONS ")) {
                            // 提取HTTP方法
                            String[] lines = payloadStr.split("\\r?\\n");
                            if (lines.length > 0) {
                                String firstLine = lines[0];
                                if (firstLine.contains("HTTP")) {
                                    String method = firstLine.split("\\s+")[0];
                                    appInfo.append(" ").append(method);
                                    details = method + "请求";
                                    
                                    // 提取Host头部中的域名
                                    for (String line : lines) {
                                        if (line.toLowerCase().startsWith("host:")) {
                                            String host = line.substring(5).trim();
                                            // 移除端口号（如果有）
                                            if (host.contains(":")) {
                                                host = host.split(":")[0];
                                            }
                                            if (packetInfo != null && !host.isEmpty()) {
                                                packetInfo.setHostHeader(host);
                                            }
                                            break;
                                        }
                                    }
                                }
                            }
                        } else if (payloadStr.startsWith("HTTP/")) {
                            // HTTP响应
                            String[] lines = payloadStr.split("\\r?\\n");
                            if (lines.length > 0) {
                                String firstLine = lines[0];
                                if (firstLine.contains("HTTP")) {
                                    appInfo.append(" Response");
                                    // 提取状态码
                                    String[] parts = firstLine.split("\\s+");
                                    if (parts.length >= 2) {
                                        String statusCode = parts[1];
                                        appInfo.append(" ").append(statusCode);
                                        details = "HTTP响应 " + statusCode;
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (Exception e) {
                // 忽略解析错误
            }
        } else if (srcPort == 443 || dstPort == 443) {
            protocol = "HTTPS";
            appInfo.append("[HTTPS]");
        } else if (srcPort == 21 || dstPort == 21) {
            protocol = "FTP";
            appInfo.append("[FTP]");
        } else if (srcPort == 22 || dstPort == 22) {
            protocol = "SSH";
            appInfo.append("[SSH]");
        } else if (srcPort == 23 || dstPort == 23) {
            protocol = "Telnet";
            appInfo.append("[Telnet]");
        } else if (srcPort == 25 || dstPort == 25) {
            protocol = "SMTP";
            appInfo.append("[SMTP]");
        } else if (srcPort == 110 || dstPort == 110) {
            protocol = "POP3";
            appInfo.append("[POP3]");
        } else if (srcPort == 143 || dstPort == 143) {
            protocol = "IMAP";
            appInfo.append("[IMAP]");
        } else if (srcPort == 993 || dstPort == 993) {
            protocol = "IMAPS";
            appInfo.append("[IMAPS]");
        } else if (srcPort == 995 || dstPort == 995) {
            protocol = "POP3S";
            appInfo.append("[POP3S]");
        } else if (srcPort == 3389 || dstPort == 3389) {
            protocol = "RDP";
            appInfo.append("[RDP]");
        } else if (srcPort == 5900 || dstPort == 5900) {
            protocol = "VNC";
            appInfo.append("[VNC]");
        }
        
        // 设置应用层信息到PacketInfo
        if (packetInfo != null && !protocol.isEmpty()) {
            packetInfo.setApplicationProtocol(protocol);
            packetInfo.setApplicationInfo(details);
        }
        
        return appInfo.toString();
    }
    
    private String formatTimestamp(long timestamp) {
        LocalDateTime dateTime = LocalDateTime.ofInstant(Instant.ofEpochMilli(timestamp), ZoneId.systemDefault());
        return timeFormatter.format(dateTime);
    }
    
    public List<PacketInfo> getAllPackets() throws SQLException {
        return dbManager.getAllPackets();
    }
    
    public PacketInfo getPacketById(int id) throws SQLException {
        return dbManager.getPacketById(id);
    }
    
    public void close() throws SQLException {
        if (dbManager != null) {
            dbManager.close();
        }
    }
    
    // 保存数据包到SQLite数据库（cache.db）
    public void savePacketsToDatabase() throws SQLException {
        // 首先确保缓存中的数据全部写入数据库
        flushCacheToDatabase();
        
        // 获取所有数据包
        List<PacketInfo> packets = dbManager.getAllPackets();
        
        if (packets.isEmpty()) {
            throw new SQLException("没有数据包可以保存");
        }
        
        System.out.println("开始保存数据包到SQLite数据库 (cache.db)");
        System.out.println("内存计数: " + capturedPacketCount.get() + " 个数据包");
        System.out.println("数据库记录: " + packets.size() + " 个数据包");
        
        // 检查计数一致性
        if (capturedPacketCount.get() != packets.size()) {
            System.out.println("警告: 内存计数(" + capturedPacketCount.get() + ")与数据库记录(" + packets.size() + ")不一致");
            System.out.println("差异: " + Math.abs(capturedPacketCount.get() - packets.size()) + " 个数据包");
        }
        
        int totalPackets = packets.size();
        int packetsWithRawData = 0;
        
        for (PacketInfo packetInfo : packets) {
            byte[] packetData = dbManager.getPacketRawData(packetInfo.getNumber());
            if (packetData != null && packetData.length > 0) {
                packetsWithRawData++;
            }
        }
        
        System.out.println("保存完成: 成功保存 " + totalPackets + " 个数据包到cache.db");
        System.out.println("其中 " + packetsWithRawData + " 个数据包包含原始字节数据");
        System.out.println("✓ 数据包已成功保存到SQLite数据库 (cache.db)");
        
        // 显示数据库文件信息
        File dbFile = new File("cache.db");
        if (dbFile.exists()) {
            System.out.println("数据库文件大小: " + dbFile.length() + " 字节");
            System.out.println("数据库文件路径: " + dbFile.getAbsolutePath());
        }
    }
    
    // 从外部数据库文件加载数据包
    public void loadPacketsFromDatabase(String dbFilePath) throws SQLException, IOException {
        // 检查数据库文件是否有效
        if (!dbManager.isValidDatabaseFile(dbFilePath)) {
            throw new IOException("无效的数据库文件或文件不包含数据包表");
        }
        
        System.out.println("开始从数据库文件加载数据包: " + dbFilePath);
        
        // 从外部数据库文件加载数据包
        List<PacketInfo> externalPackets = dbManager.loadPacketsFromDatabase(dbFilePath);
        
        if (externalPackets.isEmpty()) {
            throw new SQLException("数据库文件中没有数据包");
        }
        
        System.out.println("从数据库文件加载了 " + externalPackets.size() + " 个数据包");
        
        // 清空当前数据库中的数据包
        dbManager.clearPackets();
        
        // 将外部数据包插入到当前数据库
        int insertedCount = 0;
        for (PacketInfo packetInfo : externalPackets) {
            try {
                dbManager.insertPacket(packetInfo);
                insertedCount++;
                
                // 每100个包输出一次进度
                if (insertedCount % 100 == 0) {
                    System.out.println("已插入 " + insertedCount + " 个数据包");
                }
            } catch (SQLException e) {
                System.err.println("插入数据包 " + packetInfo.getNumber() + " 时发生错误: " + e.getMessage());
            }
        }
        
        System.out.println("加载完成: 成功插入 " + insertedCount + " 个数据包到当前数据库");
        System.out.println("✓ 数据包已成功从数据库文件加载");
        
        // 显示数据库文件信息
        File dbFile = new File(dbFilePath);
        if (dbFile.exists()) {
            System.out.println("源数据库文件大小: " + dbFile.length() + " 字节");
            System.out.println("源数据库文件路径: " + dbFile.getAbsolutePath());
        }
    }
    
    // 验证数据包有效性
    private boolean isValidPacket(Packet packet) {
        if (packet == null) {
            return false;
        }
        
        // 检查数据包长度
        byte[] rawData = packet.getRawData();
        if (rawData == null || rawData.length == 0) {
            return false;
        }
        
        // 检查最小数据包长度（以太网帧最小64字节）
        if (rawData.length < 14) { // 以太网头部14字节
            return false;
        }
        
        // 检查数据包边界（防止截断的数据包）
        if (rawData.length > 65536) { // 最大以太网帧长度
            return false;
        }
        
        return true;
    }
    
    // 验证解析后的PacketInfo对象
    private boolean isValidPacketInfo(PacketInfo packetInfo) {
        if (packetInfo == null) {
            return false;
        }
        
        // 检查基本字段
        if (packetInfo.getTimestamp() <= 0) {
            return false;
        }
        
        if (packetInfo.getSource() == null || packetInfo.getSource().isEmpty()) {
            return false;
        }
        
        if (packetInfo.getDestination() == null || packetInfo.getDestination().isEmpty()) {
            return false;
        }
        
        if (packetInfo.getProtocol() == null || packetInfo.getProtocol().isEmpty()) {
            return false;
        }
        
        // 检查原始数据
        byte[] rawData = packetInfo.getRawData();
        if (rawData == null || rawData.length == 0) {
            return false;
        }
        
        return true;
    }
    
    // 获取统计信息
    public void printStatistics() {
        int totalPackets = capturedPacketCount.get();
        int invalidPackets = invalidPacketCount.get();
        int failedPackets = failedPacketCount.get();
        int validPackets = totalPackets - invalidPackets - failedPackets;
        
        System.out.println("=== 数据包解析统计 ===");
        System.out.println("总数据包数: " + totalPackets);
        System.out.println("有效数据包: " + validPackets);
        System.out.println("无效数据包: " + invalidPackets);
        System.out.println("处理失败包: " + failedPackets);
        System.out.println("准确率: " + String.format("%.2f%%", (double)validPackets / totalPackets * 100));
        System.out.println("====================");
    }
    
    // 获取流跟踪器实例
    public StreamTracker getStreamTracker() {
        return streamTracker;
    }
}