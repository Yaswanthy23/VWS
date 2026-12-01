import asyncio
import httpx
import websockets
from app.core.token_service import create_access_token

async def verify():
    # 1. Mint valid admin token matching the active session
    token = create_access_token(user_id=1, jti="c991e728f38c7100512041de3c40f7b3fb7bf9503b449e801434b76bbc2235c4", role="admin")
    
    # 2. Request terminal ticket for VM 3 (sample)
    async with httpx.AsyncClient() as client:
        tr = await client.post('http://127.0.0.1:8000/api/v1/vms/3/terminal/ticket', headers={'Authorization': f'Bearer {token}'})
        ticket = tr.json()['ticket']
        print('[1] Ticket acquired successfully:', ticket[:16] + '...')

    # 3. Connect WebSocket using the user's exact Origin: http://192.168.232.1:3000
    ws_url = f"ws://127.0.0.1:8000/api/v1/vms/3/terminal/ws?ticket={ticket}"
    async with websockets.connect(ws_url, additional_headers={'Origin': 'http://192.168.232.1:3000'}) as ws:
        print('[2] WebSocket connected successfully with Origin http://192.168.232.1:3000!')
        msg = await asyncio.wait_for(ws.recv(), timeout=5.0)
        print('[3] Received raw PTY data from SSH shell!')
        print('    Length:', len(msg), 'bytes')
        print('    Preview:', repr(msg[:120]))
        
        # Send a command to verify bidirectional communication
        await ws.send(b"uname -a\n")
        reply = await asyncio.wait_for(ws.recv(), timeout=5.0)
        print('[4] Bidirectional PTY communication verified! Reply preview:', repr(reply[:120]))

if __name__ == '__main__':
    asyncio.run(verify())
