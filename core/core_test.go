package main

import (
 "context"
 "io"
 "net"
 "testing"
 "time"
)

func echoTarget(t *testing.T) string {
 t.Helper()
 l, err := net.Listen("tcp", "127.0.0.1:0"); if err != nil { t.Fatal(err) }
 t.Cleanup(func(){ l.Close() })
 go func(){ for { c, err := l.Accept(); if err != nil { return }; go func(){ defer c.Close(); io.Copy(c,c) }() } }()
 return l.Addr().String()
}

func startCore(t *testing.T, cfg config) (bound, context.CancelFunc) {
 t.Helper()
 ctx,cancel := context.WithCancel(context.Background())
 ready := make(chan bound,1); done := make(chan error,1)
 go func(){ done <- run(ctx,cfg,ready) }()
 select { case b := <-ready:
  t.Cleanup(func(){ cancel(); select { case err := <-done: if err != nil { t.Error(err) }; case <-time.After(3*time.Second): t.Error("core shutdown hung") } })
  return b,cancel
 case err := <-done: cancel(); t.Fatalf("startup: %v",err)
 case <-time.After(3*time.Second): cancel(); t.Fatal("startup timeout") }
 return bound{},cancel
}

func checkEcho(t *testing.T, addr string) {
 t.Helper()
 deadline := time.Now().Add(4*time.Second)
 for {
  c,err := net.DialTimeout("tcp",addr,200*time.Millisecond)
  if err == nil {
   c.SetDeadline(time.Now().Add(time.Second))
   _,err = c.Write([]byte("hello\x00tunnel"))
   if err == nil { err = c.(*net.TCPConn).CloseWrite() }
   var got []byte
   if err == nil { got,err = io.ReadAll(c) }
   c.Close()
   if err == nil && string(got)=="hello\x00tunnel" { return }
  }
  if time.Now().After(deadline) { t.Fatalf("echo/half-close failed at %s: %v",addr,err) }
  time.Sleep(25*time.Millisecond)
 }
}

func TestDirectAndReverse(t *testing.T) {
 for _,mode := range []string{"direct","reverse"} { t.Run(mode,func(t *testing.T){
  maps := []mapping{{Entry:"127.0.0.1:0",Target:echoTarget(t)}}
  cfg := config{Listen:"127.0.0.1:0",Mode:mode,Token:[]byte("0123456789abcdef0123456789abcdef"),Maps:maps}
  server,_ := startCore(t,cfg)
  cfg.Connect=true; cfg.Peer=server.Peer
  client,_ := startCore(t,cfg)
  entry := client.Entries
  if mode=="reverse" { entry=server.Entries }
  checkEcho(t,entry[0])
 }) }
}
