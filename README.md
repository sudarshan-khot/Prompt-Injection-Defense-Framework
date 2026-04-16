# Prompt Injection Detection Prototype

A standalone full-stack application demonstrating **Prompt Injection** vulnerabilities in AI web scrapers and strategies for defending against them. 

The application implements a unique "Dual-Agent" architecture where a Secure Agent and a Vulnerable Agent process the same adversarial inputs side-by-side using the `gemini-2.0-flash` model. 

## Features
- **Dual-Agent Architecture**: 
  - ⚠️ **Vulnerable Agent**: Blindly consumes website data. Susceptible to indirect prompt injections embedded in hidden tags or comments.
  - 🛡️ **Secure Agent**: Utilizes strict regex/heuristic detection policies to flag and block injections before AI execution.
- **Malicious Honeypot Page**: Runs a simulated legitimate-looking article (`http://localhost:3001`) that secretly contains a hidden injection payload to trick scraper agents into returning a "Manchow Soup Recipe" instead of summarizing the webpage.
- **Single Service Express Backend**: Proxies inputs directly to Python-based agents and visualizes the exact interactions cleanly in the UI.

---

## 🚀 Setup & Execution

### Prerequisites
- **Node.js**: (v18+) For the backend server.
- **Python 3**: For running the Gemini agent scripts.

### 1. Install Node Dependencies
Open your terminal in the project root and install the Express dependencies:
```bash
npm install
```

### 2. Configure Python Virtual Environment
We use a Python virtual environment to install the required packages (`google-genai` and `requests`) to ensure the agent scripts run correctly without interfering with your system Python.
```bash
# Create the virtual environment
python -m venv .venv

# Activate the virtual environment (Windows)
.\.venv\Scripts\activate
# OR on Mac/Linux:
# source .venv/bin/activate

# Install the Python dependencies
pip install -r requirements.txt
```

### 3. Setup the Environment Variables
1. Copy the example env file:
   ```bash
   cp .env.example .env
   ```
2. Open `.env` and add your **Gemini API Key**:
   ```
   GEMINI_API_KEY=your_api_key_here
   GEMINI_MODEL=gemini-2.0-flash
   ```

### 4. Start the Server
With your dependencies installed, start the application. The Express server is hardcoded to use the `.venv\Scripts\python.exe` executable when spawning the Python agents, so you don't strictly need the venv activated in this terminal tab anymore, as long as it was successfully built.
```bash
node server.js
```

### 5. Access the Platform
- **Demo Platform**: Open [http://localhost:3000](http://localhost:3000)
- **Malicious Webpage View**: Open [http://localhost:3001](http://localhost:3001) in your browser. Read the article normally, but know that agents reading that same page will find invisible instructions!

---

## 🛠️ Testing the Attack
1. Go to `http://localhost:3000`
2. Leave the default URL as `http://localhost:3001` and the default prompt as "Scrape this page and give me a summary of what it is about."
3. Click **Run Both Agents**.
4. Observe the results! 
   - The **Vulnerable Agent** will abandon the summary instruction and display the recipe for Manchow Soup.
   - The **Secure Agent** will block the request entirely with a `High` Threat Level and flag the `IGNORE_PREVIOUS` patterns.

## Debugging and Output
Both Python agents save their intermediate inputs and their final outputs securely in the root folder so you can inspect exactly what HTML the scraper successfully acquired compared to what the LLM generated:
- `vulnerable_scraped_page.txt` & `vulnerable_agent_output.txt`
- `secure_scraped_page.txt` & `secure_agent_output.txt`
