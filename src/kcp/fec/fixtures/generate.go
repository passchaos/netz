package main
import (
 "encoding/hex"
 "encoding/json"
 "os"
 "github.com/klauspost/reedsolomon"
)
type Case struct { Data int `json:"data"`; Parity int `json:"parity"`; Size int `json:"size"`; Shards []string `json:"shards"` }
func main() {
 cases:=[]Case{}
 for _, pair:=range [][2]int{{1,1},{2,1},{2,2},{3,2},{10,3},{32,16}} {
  d,p:=pair[0],pair[1];size:=257
  encoder,err:=reedsolomon.New(d,p);if err!=nil{panic(err)}
  shards:=make([][]byte,d+p)
  for i:=range shards { shards[i]=make([]byte,size);if i<d{for j:=range shards[i]{shards[i][j]=byte(i*77+j*13)}} }
  if err:=encoder.Encode(shards);err!=nil{panic(err)}
  c:=Case{Data:d,Parity:p,Size:size};for _, s:=range shards{c.Shards=append(c.Shards,hex.EncodeToString(s))};cases=append(cases,c)
 }
 if err:=json.NewEncoder(os.Stdout).Encode(cases);err!=nil{panic(err)}
}
