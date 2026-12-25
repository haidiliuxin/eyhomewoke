# A 模块：静态扫描引擎

Python 3.10+。从项目根目录执行：

    python -m pip install -r requirements.txt
    python -m unittest -v
    python main.py ./input --rules ./enabled_rules --timeout 30

input 可为文件或目录，规则目录应放在目标之外。也可用 python -m pip install . 安装命令 eyscan。标准输出每行一条 JSON，标准错误输出批次摘要。空目录返回零条；请检查每行 status，不以进程退出码判断文件安全。

## 技术报告：架构与检测流程

B 提供可信的已启用规则目录（每个 .yar/.yara 文件独立命名空间，禁用 include）或编译后的 yara.Rules 对象。规则在批次开始前编译一次；语法错误阻止启动。目录按名称排序递归遍历，逐文件读取，不运行文件、不解压归档。SHA-256 和匹配使用同一份内存快照。默认单文件上限 128 MiB，超限记录 error 而非 no_hit。多条命中保留命名空间和规则名，每文件只回调一次。命名空间按规则文件排序编号，跨版本比较需另存规则清单。

## C、D 对接

    from engine import Scanner, load_rules
    job = Scanner(load_rules("enabled_rules"))
    summary = job.run(target, on_result=save_row, on_progress=show_progress)

C 每批新建 job，在工作线程调用 run，进度回调接收已处理数和文件名，通过信号更新界面。停止按钮调用 job.cancel()。协作式停止，不强制打断阻塞 I/O 或正在运行的 YARA 调用；超时为单文件软限制。取消后未处理项不生成记录。回调异常将上抛，调用方需处理存储故障。

D 的 save_row 接受字典：run_id、sample_id、name、sha256、status、verdict、rule_ids、error_code、elapsed_ms。ID 是批次和记录的 UUID，跨批次关联使用 SHA-256。仅 ok 有 hit/no_hit 判定，error、timeout、cancelled 不计入分类。目录访问错误也会产生错误记录，统计时需区分。摘要含 run_id、processed、cancelled。

## D 模块：数据库、统计和导出

运行 `python demo_d.py` 可在 `reports/` 下生成独立的演示数据库、标签、CSV 和 SVG。演示仅使用合成记录。执行 `python -m unittest -v` 可验证 A 和 D 的接口，联调使用临时无害文本。

原命令行仍输出 JSON。A 和 C 可用 `database.run_and_store` 接入存储。详见 [D 模块接入与字段说明](database/README.md)。团队 GUI、正式规则包和统一样本测试仍待整合。
