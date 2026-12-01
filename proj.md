smart dns 设计：

1. 在特定端口提供安全的 dns 服务。并且根据目标分流。
2. 交付要求：单一二进制，+GeoSite GeoIP 数据库，+config.example.toml。
3. 运行平台：linux/macos/windows/linux based modern router。 其中 windows 要求可以合理配置后以 ntservice 运行。
4. 性能要求：二进制包体小，运行 footprint 低，毕竟还想要跑在路由器上呢。
5. 运行方式：在指定的 IP:53 运行，考虑到可能和系统冲突，允许 127.0.35.53:53 这样的监听地址。根据配置合理的分发 dns 请求。
6. rules 语法：是一系列有顺序要求的指令，满足任一指令不再往下追，执行相应的 action。比如：
   * GeoSite,CN,UPSTREAM1  : 表示用 geosite 匹配传入域名，满足目标，使进行 action upstream1。 这个 action 里可以配置一个或多个上级服务器。支持传统 dns 和 http dns。
   * name,localhost,[127.0.0.1]
   * name,testserver.com,[192.168.2.2,192.168.2.3]
   * suffix,google.com,[192.168.2.4]
   * regex,/.*magic\\.app\\.run/,NXDOMAIN
   * wildcard,*app.google.com,NODATA
   * ,,DEFAULT
7. 

