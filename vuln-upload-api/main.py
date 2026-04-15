from fastapi import FastAPI,File,UploadFile
from fastapi.responses import JSONResponse
from pathlib import Path
import shutil

app = FastAPI(
    title="Vuln Upload API",
    description="故意不安全的文件上传接口（靶场用）",
)

UPLOAD_DIR = Path("uploads")
UPLOAD_DIR.mkdir(parents=True, exist_ok = True)

@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
     """
     非常不安全的上传接口示例：
     - 不限制拓展名
     - 不校验MIME类型
     - 不检查文件内容
     - 直接用原始文件名保存
     """
     save_path = UPLOAD_DIR / file.filename
    
     with save_path.open("wb") as f:
         shutil.copyfileobj(file.file, f)
     
     return JSONResponse(
         {
              "ok":True,
              "msg":"File uploaded(INSECURE).",
              "filename":file.filename,
              "saved_to":str(save_path.resolve()),
          }
     )

@app.get("/")
async def root():
    return {"msg":"Vuln Upload API running. POST /upload with form-data field 'file'."}
