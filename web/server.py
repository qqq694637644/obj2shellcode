import socket
import threading
from fastapi import FastAPI
import uvicorn

# --- 全局变量，用于存储连接状态 ---
connections = []
server_running = False

# --- Socket 服务器部分 ---
def socket_server():
    global server_running, connections
    host = '0.0.0.0'  # 监听所有网络接口
    port = 7878

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.bind((host, port))
    server_socket.listen(5)
    server_running = True
    print(f"Socket server listening on {host}:{port}")

    while True:
        try:
            conn, addr = server_socket.accept()
            print(f"Connected by {addr}")
            connections.append(conn)
            # 在新线程中处理每个客户端的通信
            client_thread = threading.Thread(target=handle_client, args=(conn, addr))
            client_thread.start()
        except Exception as e:
            print(f"Socket server error: {e}")
            server_running = False
            break

def handle_client(conn, addr):
    global connections
    try:
        while True:
            data = conn.recv(4096)
            if not data:
                break  # 客户端关闭了连接
            # 在这里可以添加处理接收到的数据的逻辑
            # 例如: print(f"Received from {addr}: {data}")
    except Exception as e:
        print(f"Error with client {addr}: {e}")
    finally:
        print(f"Connection from {addr} closed.")
        connections.remove(conn)
        conn.close()

# --- FastAPI 应用部分 ---
app = FastAPI()

@app.get("/status")
def get_status():
    """
    获取 Socket 服务器的连接状态
    """
    return {
        "server_running": server_running,
        "connected_clients": len(connections)
    }

# --- 启动 ---
if __name__ == "__main__":
    # 在后台线程中启动 socket 服务器
    socket_thread = threading.Thread(target=socket_server, daemon=True)
    socket_thread.start()

    # 启动 FastAPI 应用
    # 注意：在实际部署时，你应该使用 Gunicorn 等生产服务器
    uvicorn.run(app, host="0.0.0.0", port=8000)