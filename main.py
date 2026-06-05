from mcp.server.fastmcp import FastMCP
from app.config import settings
from app.tools import register_tools
from app.prompts import register_prompts

# Create server
mcp = FastMCP("DFIRShim - Autonomous IR Agent")

# Register all tools and prompts
register_tools(mcp)
register_prompts(mcp)

if __name__ == "__main__":
    mcp.run()