# pcx

容器间横向移动工具。**只需要普通容器权限（默认配置，无挂载、无特权、无额外 capabilities），只要共用同一个镜像层，就能横向移动到同层的其他容器，包括特权容器**；三个漏洞原本的本地提权用法也保留了。

- **容器 / pod 之间**：改共享 libc 的 `read()` 入口，同镜像层的容器（包括 `--privileged` 特权容器）下一次调用 `read()` 时自动回连到工具，并在它自己的容器里启动一个 shell；原进程继续运行，服务不中断。
- **Kubernetes**：改特权 DaemonSet（如 kube-proxy）在共享镜像层里会执行的二进制，等它以特权执行时回连。
- **本地提权**：改当前环境里 setuid-root 可执行文件的入口点，拿到本机 / 本容器的 root shell。

目标容器不需要挂载或额外权限，只要和当前容器共用同一个镜像层，且宿主机满足 Dirty Wrap (CVE-2026-145930)、Copy Fail (CVE-2026-31431) 或 Dirty Frag (CVE-2026-43284) 之一。

## 截图

`./pcx probe` 只读检查当前环境的 libc（`read()` 入口、cave 空间）和三个写后端哪个能用，不写任何东西；非 K8s 环境显示 `[NONE] not kubernetes`：

![probe](images/probe.png?v=3)

注入后同层容器自动回连。`list` 查看已上线的容器（hostname 和 IP），`target` 选一个，`exec` 在它里面执行命令：

![sessions](images/sessions.png?v=2)

管理端会自动读取每个会话的 `Uid` 和 `CapEff`，特权容器在日志和 `list` 里用红色 `[PRIVILEGED]` 标出：

![privileged](images/privileged.png)
## 子命令

| 子命令 | 说明 |
| --- | --- |
| `probe` | 只读探测：当前环境（`[POD]` / `[NODE]` / `[NONE]`）、libc 布局、各写后端是否可用、k8s 目标二进制 |
| `inject` | 容器间横向：在共享 libc 的 `read()` 入口装钩子，等同层容器回连 |
| `restore` | 还原 `inject` 改过的 `read()` 入口和 cave |
| `lpe` | 本地提权：覆盖 setuid-root ELF 的入口点 |
| `k8s` | Kubernetes：覆盖特权 DaemonSet 会执行的二进制入口点 |


