package com.Jshark.config.validation;

import java.util.ArrayList;
import java.util.List;

/**
 * 验证结果
 * 
 * <p>包含配置验证的详细结果信息。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ValidationResult {
    
    private final List<String> errors;
    private final List<String> warnings;
    private final List<String> successes;
    
    /**
     * 默认构造函数
     */
    public ValidationResult() {
        this.errors = new ArrayList<>();
        this.warnings = new ArrayList<>();
        this.successes = new ArrayList<>();
    }
    
    /**
     * 添加错误信息
     * 
     * @param error 错误信息
     */
    public void addError(String error) {
        errors.add(error);
    }
    
    /**
     * 添加警告信息
     * 
     * @param warning 警告信息
     */
    public void addWarning(String warning) {
        warnings.add(warning);
    }
    
    /**
     * 添加成功信息
     * 
     * @param success 成功信息
     */
    public void addSuccess(String success) {
        successes.add(success);
    }
    
    /**
     * 检查验证是否通过
     * 
     * @return 是否通过验证
     */
    public boolean isValid() {
        return errors.isEmpty();
    }
    
    /**
     * 检查是否有警告
     * 
     * @return 是否有警告
     */
    public boolean hasWarnings() {
        return !warnings.isEmpty();
    }
    
    /**
     * 获取所有错误信息
     * 
     * @return 错误信息列表
     */
    public List<String> getErrors() {
        return new ArrayList<>(errors);
    }
    
    /**
     * 获取所有警告信息
     * 
     * @return 警告信息列表
     */
    public List<String> getWarnings() {
        return new ArrayList<>(warnings);
    }
    
    /**
     * 获取所有成功信息
     * 
     * @return 成功信息列表
     */
    public List<String> getSuccesses() {
        return new ArrayList<>(successes);
    }
    
    /**
     * 获取错误数量
     * 
     * @return 错误数量
     */
    public int getErrorCount() {
        return errors.size();
    }
    
    /**
     * 获取警告数量
     * 
     * @return 警告数量
     */
    public int getWarningCount() {
        return warnings.size();
    }
    
    /**
     * 获取成功数量
     * 
     * @return 成功数量
     */
    public int getSuccessCount() {
        return successes.size();
    }
    
    /**
     * 获取验证摘要
     * 
     * @return 验证摘要
     */
    public String getSummary() {
        StringBuilder summary = new StringBuilder();
        summary.append("验证结果: ");
        
        if (isValid()) {
            summary.append("通过");
            if (hasWarnings()) {
                summary.append(" (有警告)");
            }
        } else {
            summary.append("失败");
        }
        
        summary.append(" - 错误: ").append(getErrorCount());
        summary.append(", 警告: ").append(getWarningCount());
        summary.append(", 成功: ").append(getSuccessCount());
        
        return summary.toString();
    }
    
    /**
     * 获取详细验证报告
     * 
     * @return 详细报告
     */
    public String getDetailedReport() {
        StringBuilder report = new StringBuilder();
        report.append("=== 配置验证报告 ===\n");
        report.append("总体结果: ").append(isValid() ? "通过" : "失败").append("\n\n");
        
        if (!errors.isEmpty()) {
            report.append("错误信息 (" + errors.size() + "):\n");
            for (int i = 0; i < errors.size(); i++) {
                report.append("  " + (i + 1) + ". " + errors.get(i) + "\n");
            }
            report.append("\n");
        }
        
        if (!warnings.isEmpty()) {
            report.append("警告信息 (" + warnings.size() + "):\n");
            for (int i = 0; i < warnings.size(); i++) {
                report.append("  " + (i + 1) + ". " + warnings.get(i) + "\n");
            }
            report.append("\n");
        }
        
        if (!successes.isEmpty()) {
            report.append("成功信息 (" + successes.size() + "):\n");
            for (int i = 0; i < successes.size(); i++) {
                report.append("  " + (i + 1) + ". " + successes.get(i) + "\n");
            }
        }
        
        return report.toString();
    }
    
    /**
     * 合并另一个验证结果
     * 
     * @param other 另一个验证结果
     */
    public void merge(ValidationResult other) {
        this.errors.addAll(other.errors);
        this.warnings.addAll(other.warnings);
        this.successes.addAll(other.successes);
    }
}