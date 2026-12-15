// 安全版仅在配置阶段运行本地网页，停用上游版本检查。
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ethang20261213-png/CourseHelper/config"
	"github.com/ethang20261213-png/CourseHelper/internal/privatefs"
	"github.com/ethang20261213-png/CourseHelper/log"
	"github.com/ethang20261213-png/CourseHelper/pkg/course"
	"github.com/ethang20261213-png/CourseHelper/pkg/login"
	"github.com/ethang20261213-png/CourseHelper/pkg/web"
	"github.com/ethang20261213-png/CourseHelper/vars"
)

// 程序结束信号
var channel = make(chan string)

func main() {
	// 用于结束程序
	defer func() {
		fmt.Println("按回车退出…")
		fmt.Scanln()
	}()
	ctx := context.Background()

	vars.ShowPortal()

	debug := flag.Bool("debug", false, "启用不含请求及响应正文的调试日志")
	flag.Parse()
	if err := log.Init(*debug || os.Getenv("CH_DEBUG") == "1"); err != nil {
		fmt.Fprintln(os.Stderr, "日志权限或初始化失败，已停止运行")
		return
	}
	defer log.Close()
	for _, path := range []string{"course.json", "ClientBodyConfig.json"} {
		if err := privatefs.Tighten(path); err != nil && !os.IsNotExist(err) {
			log.Error("无法收紧本地缓存权限，已停止运行", path)
			return
		}
	}
	srv, err := web.StartWebServer()
	if err != nil {
		log.Error("启动本地配置服务失败", err)
		return
	}
	log.Info("网页保存完成后按回车继续，配置链接将立即失效")
	fmt.Scanln()
	stopCtx, stop := context.WithTimeout(ctx, 2*time.Second)
	err = web.Shutdown(stopCtx, srv)
	stop()
	if err != nil {
		log.Error("关闭配置服务失败，已停止运行", err)
		return
	}

	// 读取配置文件
	log.Info("开始读取配置文件...")
	cfg, err := config.InitCfg()
	if err != nil {
		log.Error("读取配置文件失败: ", err)
		return
	}
	log.Info("读取配置文件成功")
	log.Info(log.ErrorColor("Notice！: 读取配置文件后，如果配置文件有修改，请重启程序"))

	// 登录
	log.Info("开始登录...")
	c, err := login.Login(cfg)
	if err != nil {
		log.Error("登录失败...")
		return
	}
	log.Info("登录成功...")

	// 获取课程信息
	log.Info("开始获取课程信息...")
	courses, err := course.GetCourse(c, cfg)
	if err != nil {
		log.Error("获取课程信息失败: ", err)
		return
	}
	log.Info("获取课程信息成功...")

	cancelCtx, cancel := context.WithCancel(ctx)
	// 捕获终止信号
	stopChan := make(chan os.Signal, 1)
	signal.Notify(stopChan, syscall.SIGINT, syscall.SIGTERM)

	// 选退课
	if cfg.WaitCourse.Enabled == "1" {
		go course.WaitCourse(cancelCtx, channel, c, cfg, courses)
	} else {
		go course.RunSelectCourse(cancelCtx, channel, c, cfg, courses)
	}

	select {
	case <-stopChan:
		log.Info("收到终止信号，正在退出...")
		cancel()
	case <-channel:
		log.Info("此程序已完成，正在退出...")
		cancel()
	}
}
