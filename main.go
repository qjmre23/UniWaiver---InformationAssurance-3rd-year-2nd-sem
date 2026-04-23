package main

import (
    "embed"

    "github.com/wailsapp/wails/v2"
    "github.com/wailsapp/wails/v2/pkg/options"
    "github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend
var assets embed.FS

func main() {
    app, err := NewApp()
    if err != nil {
        panic(err)
    }

    err = wails.Run(&options.App{
        Title:     "UnWaiver",
        Width:     1440,
        Height:    920,
        MinWidth:  1080,
        MinHeight: 720,
        AssetServer: &assetserver.Options{
            Assets: assets,
        },
        OnStartup: app.startup,
        OnShutdown: app.shutdown,
        Bind: []interface{}{
            app,
        },
    })
    if err != nil {
        panic(err)
    }
}
