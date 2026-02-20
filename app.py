from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from presidio_analyzer import AnalyzerEngine
from presidio_anonymizer import AnonymizerEngine
import re
import os
import json
from datetime import datetime
import docx
import PyPDF2
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import io
import base64
from collections import Counter

app = Flask(__name__, static_folder='.')
CORS(app)

# Initialize AI engines
analyzer = AnalyzerEngine()
anonymizer = AnonymizerEngine()

# History storage
history = []

# ========== PATTERNS FOR DETECTION ==========
patterns = {
    'email': r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
    'phone_indian': r"\b[6-9]\d{9}\b",
    'phone_us': r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b",
    'credit_card': r'\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b',
    'aadhaar': r'\b\d{4}[- ]?\d{4}[- ]?\d{4}\b',
    'pan': r'\b[A-Z]{5}[0-9]{4}[A-Z]{1}\b',
    'ssn': r'\b\d{3}[-]?\d{2}[-]?\d{4}\b'
}

# ========== ROUTES ==========
@app.route('/')
def serve_index():
    return send_from_directory('.', 'index.html')

# ========== MASKING ENDPOINT ==========
@app.route('/mask', methods=['POST'])
def mask_text():
    try:
        data = request.get_json()
        original_text = data.get('text', '')
        mask_type = data.get('mask_type', 'both')  # ai, regex, both
        mask_style = data.get('mask_style', 'tag')  # tag, asterisk, custom
        custom_char = data.get('custom_char', 'X')
        
        if not original_text:
            return jsonify({
                'masked': '',
                'entities_detected': 0,
                'entity_stats': {},
                'original': original_text
            })

        all_entities = []
        
        # ===== AI DETECTION =====
        if mask_type in ['ai', 'both']:
            ai_results = analyzer.analyze(text=original_text, language='en')
            for ai in ai_results:
                all_entities.append({
                    'type': ai.entity_type,
                    'start': ai.start,
                    'end': ai.end,
                    'source': 'ai'
                })
        
        # ===== REGEX DETECTION =====
        if mask_type in ['regex', 'both']:
            regex_results = []
            
            # Check each pattern
            for pattern_name, pattern in patterns.items():
                for match in re.finditer(pattern, original_text):
                    # Map pattern name to entity type
                    entity_map = {
                        'email': 'EMAIL_ADDRESS',
                        'phone_indian': 'PHONE_NUMBER',
                        'phone_us': 'PHONE_NUMBER',
                        'credit_card': 'CREDIT_CARD',
                        'aadhaar': 'AADHAAR',
                        'pan': 'PAN_CARD',
                        'ssn': 'SSN'
                    }
                    entity_type = entity_map.get(pattern_name, pattern_name.upper())
                    
                    regex_results.append({
                        'type': entity_type,
                        'start': match.start(),
                        'end': match.end(),
                        'source': 'regex'
                    })
            
            # Add regex results (avoid duplicates)
            for regex in regex_results:
                overlap = False
                for existing in all_entities:
                    if (existing['start'] <= regex['start'] and existing['end'] >= regex['end']) or \
                       (regex['start'] <= existing['start'] and regex['end'] >= existing['end']):
                        overlap = True
                        break
                if not overlap:
                    all_entities.append(regex)
        
        # Sort entities (reverse for masking)
        all_entities.sort(key=lambda x: x['start'], reverse=True)
        
        # ===== APPLY MASKING STYLE =====
        masked_text = original_text
        entity_stats = {}
        
        for entity in all_entities:
            entity_type = entity['type']
            start = entity['start']
            end = entity['end']
            length = end - start
            
            if mask_style == 'tag':
                replacement = f"<{entity_type}>"
            elif mask_style == 'asterisk':
                replacement = '*' * length
            else:  # custom
                replacement = custom_char * length
            
            masked_text = masked_text[:start] + replacement + masked_text[end:]
            entity_stats[entity_type] = entity_stats.get(entity_type, 0) + 1
        
        # Save to history
        history.append({
            'timestamp': datetime.now().strftime('%H:%M:%S'),
            'entities': len(all_entities),
            'preview': masked_text[:50] + '...' if len(masked_text) > 50 else masked_text,
            'stats': entity_stats.copy()
        })
        if len(history) > 10:
            history.pop(0)
        
        return jsonify({
            'masked': masked_text,
            'entities_detected': len(all_entities),
            'entity_stats': entity_stats,
            'original': original_text
        })
    
    except Exception as e:
        print(f"Error in mask: {str(e)}")
        return jsonify({'error': str(e)}), 500

# ========== FILE UPLOAD ENDPOINT ==========
@app.route('/upload', methods=['POST'])
def upload_file():
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400
        
        file = request.files['file']
        filename = file.filename.lower()
        text = ""
        
        # Handle different file types
        if filename.endswith('.txt'):
            text = file.read().decode('utf-8')
        elif filename.endswith('.docx'):
            doc = docx.Document(file)
            text = '\n'.join([paragraph.text for paragraph in doc.paragraphs])
        elif filename.endswith('.pdf'):
            pdf_reader = PyPDF2.PdfReader(file)
            text = ''
            for page in pdf_reader.pages:
                text += page.extract_text()
        else:
            return jsonify({'error': 'Unsupported file type. Use .txt, .docx, or .pdf'}), 400
        
        return jsonify({
            'text': text,
            'filename': file.filename,
            'length': len(text)
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ========== HISTORY ENDPOINT ==========
@app.route('/history', methods=['GET'])
def get_history():
    return jsonify({'history': history})

# ========== EXPORT REPORT ENDPOINT ==========
@app.route('/export', methods=['POST'])
def export_report():
    try:
        data = request.get_json()
        report = {
            'timestamp': datetime.now().isoformat(),
            'original': data.get('original', ''),
            'masked': data.get('masked', ''),
            'stats': data.get('stats', {}),
            'total_entities': sum(data.get('stats', {}).values())
        }
        
        filename = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        
        return jsonify({'filename': filename})
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ========== CHART ENDPOINT ==========
@app.route('/chart', methods=['POST'])
def generate_chart():
    try:
        data = request.get_json()
        stats = data.get('stats', {})
        
        if not stats:
            return jsonify({'chart': ''})
        
        # Create pie chart
        plt.figure(figsize=(8, 6))
        entities = list(stats.keys())
        counts = list(stats.values())
        
        colors = ['#667eea', '#764ba2', '#ff6b6b', '#4ecdc4', '#45b7d1', '#f9ca24', '#ff9ff6']
        plt.pie(counts, labels=entities, autopct='%1.1f%%', colors=colors[:len(entities)])
        plt.title('PII Entities Distribution', fontsize=16, fontweight='bold')
        
        # Convert to base64
        img = io.BytesIO()
        plt.savefig(img, format='png', bbox_inches='tight', dpi=100)
        img.seek(0)
        chart_base64 = base64.b64encode(img.getvalue()).decode()
        plt.close()
        
        return jsonify({'chart': chart_base64})
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    print("="*60)
    print("🚀 GHOST-WRITER PRO PLUS - ALL FEATURES ENABLED")
    print("="*60)
    print("📂 Open: http://127.0.0.1:5000")
    print("📁 Upload: .txt, .docx, .pdf")
    print("🎨 Styles: Tags, Asterisks, Custom")
    print("📊 Features: History, Charts, Export")
    print("🇮🇳 Indian PII: Aadhaar, PAN, Phone")
    print("="*60)
    app.run(debug=True, port=5000)