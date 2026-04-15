# Upload-sec-lab
本项目面向文件上传安全场景，构建了一套集**漏洞靶场、攻防知识库、轻量大模型辅助分析、上传安全网关、评测脚本与前端仪表盘**于一体的实验原型。系统用于研究不同文件上传漏洞场景下的攻击样本组织、知识表示、规则生成、网关检测与结果分析过程，重点验证“**攻击卡—攻击样本卡—防御卡—上传网关—评测结果—仪表盘**”这一闭环设计。

项目中的大模型并不直接参与在线阻断，而是用于攻击样本描述生成、防御卡说明补充与场景知识扩展；真正的上传判定仍由确定性规则、MIME/魔数识别、图片重编码（CDR）与 ClamAV 共同完成。这样做可以兼顾知识增强能力与实验可复现性。

---

## 1. 项目目标

本项目围绕以下几个问题展开：

- 如何面向文件上传场景构建结构化攻防知识库
- 如何利用轻量大模型扩展攻击样本与防御建议
- 如何将知识条目转化为上传网关可执行的规则
- 如何通过统一评测流程量化系统在不同场景下的识别效果
- 如何通过前端仪表盘形成可观测、可复盘的实验闭环

---

## 2. 系统组成

项目主要由六部分构成：

1. **文件上传靶场**
   - DVWA
   - upload-labs
   - 自建 `vuln-upload-api`

2. **攻防知识库**
   - `attack_cards/`：攻击场景定义
   - `attack_cases/`：模型生成的攻击样本卡
   - `defense_cards/`：模型与规则联合生成的防御卡

3. **轻量大模型模块**
   - 基于 Ollama 本地接入 `phi3:mini`
   - 用于攻击样本描述生成与防御卡补充

4. **上传安全网关**
   - 基于 FastAPI
   - 提供本地上传与代理上传接口
   - 执行扩展名检查、MIME/魔数识别、CDR、ClamAV 扫描与场景化规则判断

5. **评测与日志模块**
   - 根据数据集批量调用网关
   - 统计 TP / FP / FN / TN、旁路率、时延等指标
   - 输出 CSV 与数据库日志

6. **前端仪表盘**
   - 展示攻击卡、防御卡、评测结果、场景矩阵与日志
   - 支持按场景生成攻击样本、生成防御卡、热重载规则并运行评测

---

## 3. 核心设计思路

### 3.1 知识条目统一主键

系统中 `attack_cards`、`attack_cases`、`defense_cards` 三类条目共享同一 `scenario_id`。  
这个字段用于：

- 样本生成
- 规则加载
- 评测分组
- 前端展示
- 日志回溯

### 3.2 攻击样本命名规则

样本文件名采用统一格式：

```text
label__scenario_id__sample_id.ext
```

例如：

```
malicious__upload-labs-content-type-only__ct_malicious_php1.php
```

其中：

- `label`：`benign` 或 `malicious`
- `scenario_id`：场景编号
- `sample_id`：样本编号
- `ext`：文件扩展名

评测脚本会直接根据这一命名规则解析真实标签与场景信息。

### 3.3 模型与网关分层协同

模型负责“**理解与扩展**”，网关负责“**执行与裁决**”。

- `phi3:mini`：生成攻击样本卡、补充防御卡说明
- 上传网关：执行确定性检测与阻断

这种分层方式避免了将大模型输出直接作为在线安全决策，提高了实验过程的稳定性和可解释性。

### 3.4 防御卡执行机制

防御卡中的 `gateway_recommendations` 已统一为通用规则分派结构，支持：

- `handler`
- `params`
- `emit_reason`

网关中的 `apply_defense_profile()` 会通过 `RULE_HANDLERS` 自动分派执行规则，因此新增防御卡时通常不需要再手工改写大量 `if-else` 逻辑。

------

## 4. 项目目录结构

```
upload-sec-lab/
├─ kb/
│  ├─ attack_cards/          # 攻击卡
│  ├─ attack_cases/          # 攻击样本卡（LLM 生成）
│  └─ defense_cards/         # 防御卡
├─ dataset/
│  ├─ benign/                # 良性样本
│  └─ malicious/             # 恶意样本
├─ llm-tools/
│  ├─ llm_client.py
│  ├─ attack_case_generator.py
│  └─ generate_defense_rules.py
├─ upload-gateway/           # FastAPI 上传安全网关
├─ vuln-upload-api/          # 自建不安全上传 API
├─ dashboard-frontend/       # 前端仪表盘
├─ eval_gateway.py           # 评测脚本
├─ generate_samples_from_cases.py
└─ docker-compose.yml
```

------

## 5. 主要功能

### 已实现功能

- 多靶场上传环境搭建
- 攻击卡、攻击样本卡、防御卡三类知识条目管理
- 本地 `phi3:mini` 接入
- 攻击样本描述自动生成
- 样本文件自动生成
- 防御卡自动生成
- 上传网关场景化规则执行
- ClamAV 扫描与图片 CDR
- defense card 热加载
- 评测结果 CSV 输出
- 前端仪表盘展示 runs / matrix / cards / logs

### 当前重点能力

- 按 `scenario_id` 组织完整攻防实验链
- 按场景运行评测并统计结果
- 根据日志中的 `rule` / `flag` 字段解释判定来源

------

## 6. 环境准备

项目建议在 Linux 虚拟机中运行，Windows 主要作为宿主环境与浏览器访问端使用。

### 基本依赖

- Docker / Docker Compose
- Python 3
- PostgreSQL
- ClamAV
- Ollama（本地模型服务）

### 本地模型

使用 Ollama 加载：

```
phi3:mini
```

------

## 7. 快速开始

### 7.1 启动整体环境

在项目根目录下执行：

```
docker compose up -d --build
```

启动后通常包括以下服务：

- DVWA
- upload-labs
- vuln-upload-api
- upload-gateway
- PostgreSQL
- ClamAV
- dashboard-frontend

### 7.2 查看服务状态

```
docker ps
```

### 7.3 打开前端仪表盘

如果 `dashboard` 映射为 `3000:3000`，则访问：

```
http://localhost:3000
```

若浏览器运行在宿主机、服务运行在虚拟机，请使用虚拟机 IP：

```
http://<VM_IP>:3000
```

打开的前端仪表盘界面如下图所示：

<img width="1600" height="900" alt="pre_studying-2026-03-15-16-44-55" src="https://github.com/user-attachments/assets/9852f6e7-3e2e-4fca-b7c4-b3f98dd740fc" />


------



## 8. 典型使用流程

下述指令在前端仪表盘中执行对应操作按钮时，相当于执行以下指令，也可以利用命令行单独执行：

### 8.1 根据攻击卡生成攻击样本卡

```
python llm-tools/attack_case_generator.py --scenario-id upload-labs-content-type-only
```

生成结果示例：

```
kb/attack_cases/upload-labs-content-type-only_cases_llm.yaml
```

### 8.2 根据攻击样本卡生成测试样本

```
python generate_samples_from_cases.py kb/attack_cases/upload-labs-content-type-only_cases_llm.yaml
```

### 8.3 生成防御卡

```
python llm-tools/generate_defense_rules.py \
  --attack-card kb/attack_cards/upload-labs-content-type-only.yaml \
  --attack-case kb/attack_cases/upload-labs-content-type-only_cases_llm.yaml \
  --output kb/defense_cards/upload-labs-content-type-only-defense.yaml
```

### 8.4 运行一轮评测

```
python eval_gateway.py \
  --mode rules_cdr_av \
  --source llm_ct_only \
  --gateway-url http://localhost:9000/gateway/upload?src=eval
```

对于 `vuln-api` 类场景，评测入口应使用代理上传接口：

```
http://localhost:9000/gateway/proxy-upload?backend=vuln-api&src=eval
```

### 8.5 热加载防御卡

新增或修改防御卡后，可通过网关管理接口刷新缓存，而不必重建容器。

------

## 9. 评测结果说明

评测脚本会输出 CSV 文件，常见字段包括：

- `run_mode`
- `source`
- `filename`
- `label`
- `scenario_id`
- `sample_id`
- `gateway_verdict`
- `latency`
- `reasons`

### 结果字段含义

- ```
  gateway_verdict
  ```

  - `ALLOW`：允许上传
  - `BLOCK`：阻断上传
  - `ERROR`：请求或服务异常

- ```
  reasons
  ```

  - `bad_ext:*`：扩展名不符合策略
  - `bad_mime:*`：MIME/魔数识别异常
  - `clamav:*`：病毒扫描结果异常
  - `profile:*`：已匹配某个场景防御卡
  - `rule:*`：命中某条动作型规则
  - `flag:*`：命中某条标记型规则

其中：

- **`rule`** 表示规则已触发，通常会对最终裁决产生影响
- **`flag`** 更偏向风险标记与审计标签，未必直接改变 verdict

------

## 10. 前端仪表盘说明

前端已按总控台模式设计，主要页面包括：

- **总览页**：展示最近一轮运行结果与原因命中情况
- **评测结果页**：展示历史 runs 与单轮详情
- **场景矩阵页**：展示 `scenario_id × TP/FP/FN/TN × rule hit`
- **卡片中心**：查看攻击卡、攻击样本卡、防御卡
- **总控台**：支持按场景生成样本、生成防御卡、热重载规则并发起评测

------

## 11. 已解决的关键工程问题

在项目迭代过程中，系统曾出现过一些典型问题，目前已形成相对稳定的解决方案：

- 防御卡新增后需要重建容器
  - 已改为 defense card 热加载机制
- 每新增一个场景就需要手写网关规则
  - 已改为 `handler + params + emit_reason` 的自动规则分派结构
- 前端直接访问 `gateway:9000` 导致网络错误
  - 已改为优先采用前端代理到 gateway 的方案
- 评测脚本调用网关时导致网关自阻塞
  - 已通过异步执行 `run_cmd_async / asyncio.to_thread` 进行修正
- LLM 生成样本名不规范，污染数据集目录
  - 已在样本生成阶段加入文件名清洗与安全约束

------

## 12. 项目特点

与传统的上传检测脚本相比，本项目更强调以下几点：

- 场景化知识表示，而不是单一规则堆叠
- 模型辅助分析，而不是模型直接在线阻断
- 从攻击场景到评测结果的完整闭环
- 可观测、可追踪、可复盘的实验过程
- 适合论文实验验证与系统原型展示

------

## 13. 后续改进方向

当前系统已经能够支撑多场景文件上传攻防实验，但仍有进一步完善空间：

- 提高攻击样本生成质量，减少 benign 占位样本与扩展名不一致的问题
- 丰富文件混淆与 polyglot 类场景
- 优化前端结果展示与图表联动
- 完善异常处理与运行日志
- 增强知识卡自动更新与检索能力

------

## 14. 说明

本项目面向**本地实验环境中的文件上传攻防研究与防御验证**。
 相关样本生成、规则分析与评测流程仅用于教学靶场、自建实验系统和原型研究，不面向真实生产系统或未授权目标。
