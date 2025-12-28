# ============================================
# BACKEND - Agent IA Email Security
# Fichier: agent_ia_email_security.py
# ============================================

from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import joblib
import pandas as pd
import numpy as np
from datetime import datetime
import os
import logging
from email.parser import Parser
from email import policy
import re
from textblob import TextBlob

# Configuration du logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# ============================================
# INITIALISATION FLASK
# ============================================
app = Flask(__name__, template_folder='templates')
CORS(app)  # Permettre les requêtes cross-origin

# Configuration
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max
app.config['JSON_SORT_KEYS'] = False

# ============================================
# CLASSE D'EXTRACTION DE FEATURES
# ============================================
class EmailFeatureExtractor:
    """Extrait les features d'un email pour l'analyse"""
    
    def __init__(self):
        self.suspicious_keywords = [
            'urgent', 'verify', 'account', 'suspended', 'click', 'confirm',
            'password', 'update', 'secure', 'bank', 'credit', 'prize',
            'winner', 'congratulations', 'free', 'limited', 'expire'
        ]
    
    def extract_url_features(self, text):
        """Extraction des features liées aux URLs"""
        if pd.isna(text):
            return {
                'suspicious_url_count': 0,
                'has_ip_address_url': 0,
                'shortened_url_count': 0,
                'url_with_at_symbol': 0
            }
        
        text = str(text)
        url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        urls = re.findall(url_pattern, text)
        
        ip_pattern = r'http[s]?://(?:\d{1,3}\.){3}\d{1,3}'
        has_ip = 1 if re.search(ip_pattern, text) else 0
        
        phishing_domains = ['bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly']
        shortened_count = sum(1 for url in urls if any(domain in url for domain in phishing_domains))
        
        url_with_at = 1 if any('@' in url for url in urls) else 0
        suspicious_count = sum(1 for url in urls if '@' in url or url.count('.') > 3)
        
        return {
            'suspicious_url_count': suspicious_count,
            'has_ip_address_url': has_ip,
            'shortened_url_count': shortened_count,
            'url_with_at_symbol': url_with_at
        }
    
    def extract_text_features(self, body_plain, body_html):
        """Extraction des features textuelles"""
        text = body_plain if pd.notna(body_plain) else body_html
        
        if pd.isna(text):
            return {
                'char_count': 0,
                'word_count': 0,
                'uppercase_ratio': 0,
                'digit_ratio': 0,
                'special_char_ratio': 0,
                'exclamation_count': 0,
                'question_count': 0,
                'suspicious_keyword_count': 0,
                'caps_words_count': 0,
                'avg_word_length': 0
            }
        
        text = str(text)
        char_count = len(text)
        words = text.split()
        word_count = len(words)
        
        uppercase_count = sum(1 for c in text if c.isupper())
        digit_count = sum(1 for c in text if c.isdigit())
        special_char_count = sum(1 for c in text if not c.isalnum() and not c.isspace())
        
        uppercase_ratio = uppercase_count / char_count if char_count > 0 else 0
        digit_ratio = digit_count / char_count if char_count > 0 else 0
        special_char_ratio = special_char_count / char_count if char_count > 0 else 0
        
        exclamation_count = text.count('!')
        question_count = text.count('?')
        
        text_lower = text.lower()
        suspicious_count = sum(1 for keyword in self.suspicious_keywords if keyword in text_lower)
        
        caps_words = sum(1 for word in words if word.isupper() and len(word) > 1)
        avg_word_len = np.mean([len(word) for word in words]) if words else 0
        
        return {
            'char_count': char_count,
            'word_count': word_count,
            'uppercase_ratio': uppercase_ratio,
            'digit_ratio': digit_ratio,
            'special_char_ratio': special_char_ratio,
            'exclamation_count': exclamation_count,
            'question_count': question_count,
            'suspicious_keyword_count': suspicious_count,
            'caps_words_count': caps_words,
            'avg_word_length': avg_word_len
        }
    
    def extract_subject_features(self, subject):
        """Extraction des features du sujet"""
        if pd.isna(subject):
            return {
                'subject_length': 0,
                'subject_has_re': 0,
                'subject_has_fwd': 0,
                'subject_uppercase_ratio': 0,
                'subject_has_suspicious': 0,
                'subject_word_count': 0,
                'subject_exclamation_count': 0
            }
        
        subject = str(subject)
        subject_lower = subject.lower()
        uppercase_count = sum(1 for c in subject if c.isupper())
        
        return {
            'subject_length': len(subject),
            'subject_has_re': 1 if 're:' in subject_lower else 0,
            'subject_has_fwd': 1 if 'fwd:' in subject_lower or 'fw:' in subject_lower else 0,
            'subject_uppercase_ratio': uppercase_count / len(subject) if len(subject) > 0 else 0,
            'subject_has_suspicious': 1 if any(kw in subject_lower for kw in self.suspicious_keywords) else 0,
            'subject_word_count': len(subject.split()),
            'subject_exclamation_count': subject.count('!')
        }
    
    def extract_sender_features(self, from_address, from_domain, reply_to):
        """Extraction des features de l'expéditeur"""
        features = {}
        
        if pd.isna(from_address):
            features.update({
                'sender_is_freemail': 0,
                'sender_has_number': 0,
                'sender_length': 0
            })
        else:
            from_address = str(from_address).lower()
            freemail_domains = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com']
            features['sender_is_freemail'] = 1 if any(domain in from_address for domain in freemail_domains) else 0
            features['sender_has_number'] = 1 if any(char.isdigit() for char in from_address) else 0
            features['sender_length'] = len(from_address)
        
        features['reply_to_different'] = 0
        if pd.notna(from_address) and pd.notna(reply_to):
            features['reply_to_different'] = 1 if str(from_address).lower() != str(reply_to).lower() else 0
        
        if pd.notna(from_domain):
            domain = str(from_domain)
            features['domain_length'] = len(domain)
            features['domain_has_number'] = 1 if any(char.isdigit() for char in domain) else 0
            features['domain_parts'] = domain.count('.')
        else:
            features['domain_length'] = 0
            features['domain_has_number'] = 0
            features['domain_parts'] = 0
        
        return features
    
    def extract_authentication_features(self, spf, dkim, dmarc):
        """Extraction des features d'authentification"""
        return {
            'spf_pass': 1 if str(spf).lower() == 'pass' else 0,
            'dkim_pass': 1 if str(dkim).lower() == 'pass' else 0,
            'dmarc_pass': 1 if str(dmarc).lower() == 'pass' else 0,
            'auth_all_pass': 1 if (str(spf).lower() == 'pass' and 
                                   str(dkim).lower() == 'pass' and 
                                   str(dmarc).lower() == 'pass') else 0
        }
    
    def extract_temporal_features(self, hour_of_day):
        """Extraction des features temporelles"""
        if pd.notna(hour_of_day):
            hour = int(hour_of_day)
            return {
                'is_night_time': 1 if (hour >= 22 or hour <= 6) else 0,
                'is_business_hours': 1 if (9 <= hour <= 17) else 0,
                'hour_of_day': hour
            }
        return {
            'is_night_time': 0,
            'is_business_hours': 0,
            'hour_of_day': 0
        }
    
    def extract_sentiment_features(self, text):
        """Extraction des features de sentiment"""
        if pd.isna(text) or len(str(text).strip()) == 0:
            return {
                'sentiment_polarity': 0,
                'sentiment_subjectivity': 0
            }
        
        try:
            blob = TextBlob(str(text)[:5000])
            return {
                'sentiment_polarity': blob.sentiment.polarity,
                'sentiment_subjectivity': blob.sentiment.subjectivity
            }
        except:
            return {
                'sentiment_polarity': 0,
                'sentiment_subjectivity': 0
            }
    
    def extract_all_features(self, email_data):
        """Extraction de toutes les features"""
        # Extraire TOUTES les features possibles
        all_features = {}
        
        # Features textuelles
        text_body = email_data.get('body_plain', '') or email_data.get('body_html', '')
        all_features.update(self.extract_url_features(text_body))
        all_features.update(self.extract_text_features(
            email_data.get('body_plain'), 
            email_data.get('body_html')
        ))
        
        # Features du sujet
        all_features.update(self.extract_subject_features(email_data.get('subject')))
        
        # Features expéditeur
        all_features.update(self.extract_sender_features(
            email_data.get('from_address'),
            email_data.get('from_domain'),
            email_data.get('reply_to')
        ))
        
        # Features d'authentification
        all_features.update(self.extract_authentication_features(
            email_data.get('spf_result'),
            email_data.get('dkim_result'),
            email_data.get('dmarc_result')
        ))
        
        # Features temporelles
        hour = datetime.now().hour if 'hour_of_day' not in email_data else email_data.get('hour_of_day')
        all_features.update(self.extract_temporal_features(hour))
        
        # Features de sentiment
        all_features.update(self.extract_sentiment_features(text_body))
        
        # Features additionnelles
        all_features['num_emails_in_body'] = email_data.get('num_emails_in_body', 0)
        all_features['num_phone_numbers'] = email_data.get('num_phone_numbers', 0)
        all_features['has_attachments'] = 1 if email_data.get('has_attachments') else 0
        all_features['has_html'] = 1 if email_data.get('has_html') else 0
        all_features['contains_tracking_token'] = 1 if email_data.get('contains_tracking_token') else 0
        all_features['num_received_headers'] = email_data.get('num_received_headers', 0)
        
        return all_features

# ============================================
# CLASSE AGENT IA
# ============================================
class EmailSecurityAgent:
    """Agent IA pour la détection de phishing"""
    
    def __init__(self, model_dir='models'):
        """Charger le modèle et les composants"""
        self.model_dir = model_dir
        self.extractor = EmailFeatureExtractor()
        
        try:
            # Charger le meilleur modèle
            model_files = [f for f in os.listdir(model_dir) if f.startswith('best_model_')]
            if not model_files:
                raise FileNotFoundError("Aucun modèle trouvé")
            
            self.model = joblib.load(os.path.join(model_dir, model_files[0]))
            logger.info(f"✓ Modèle chargé: {model_files[0]}")
            
            # Charger le scaler
            self.scaler = joblib.load(os.path.join(model_dir, 'scaler.pkl'))
            logger.info("✓ Scaler chargé")
            
            # Charger les features
            self.feature_names = joblib.load(os.path.join(model_dir, 'feature_names.pkl'))
            logger.info(f"✓ Features chargées: {len(self.feature_names)}")
            logger.info(f"✓ Features attendues: {self.feature_names}")
            
            # Charger metadata
            self.metadata = joblib.load(os.path.join(model_dir, 'metadata.pkl'))
            logger.info(f"✓ Metadata chargée - F1-Score: {self.metadata['best_f1']:.4f}")
            
        except Exception as e:
            logger.error(f"Erreur chargement modèle: {e}")
            raise
    
    def analyze_email(self, email_data):
        """
        Analyser un email et prédire s'il est phishing
        
        Args:
            email_data: dict avec les données de l'email
        
        Returns:
            dict avec prédiction, confiance, décision, action
        """
        try:
            # Extraction des features (TOUTES)
            all_features = self.extractor.extract_all_features(email_data)
            
            # Créer un DataFrame avec SEULEMENT les features attendues par le modèle
            features_filtered = {}
            for feat_name in self.feature_names:
                # Utiliser la feature si elle existe, sinon 0
                features_filtered[feat_name] = all_features.get(feat_name, 0)
            
            # Convertir en DataFrame
            df = pd.DataFrame([features_filtered])
            
            # Vérification (toutes les features doivent être présentes maintenant)
            if list(df.columns) != self.feature_names:
                logger.warning(f"Ordre des colonnes ajusté")
                df = df[self.feature_names]
            
            # Normaliser
            df_scaled = self.scaler.transform(df)
            
            # Prédire
            prediction = self.model.predict(df_scaled)[0]
            probabilities = self.model.predict_proba(df_scaled)[0]
            confidence = float(probabilities[1])  # Probabilité de phishing
            
            # Décision avec seuils
            if confidence < 0.3:
                decision = "SAFE"
                action = "DELIVER"
                risk_level = "LOW"
            elif 0.3 <= confidence < 0.7:
                decision = "SUSPICIOUS"
                action = "QUARANTINE"
                risk_level = "MEDIUM"
            else:
                decision = "PHISHING"
                action = "BLOCK"
                risk_level = "HIGH"
            
            # Identifier les features suspectes
            top_suspicious_features = self._get_top_suspicious_features(features_filtered)
            
            return {
                'success': True,
                'prediction': int(prediction),
                'label': 'Phishing' if prediction == 1 else 'Légitime',
                'confidence': confidence,
                'decision': decision,
                'action': action,
                'risk_level': risk_level,
                'probabilities': {
                    'legitimate': float(probabilities[0]),
                    'phishing': float(probabilities[1])
                },
                'suspicious_indicators': top_suspicious_features,
                'timestamp': datetime.now().isoformat()
            }
            
        except Exception as e:
            logger.error(f"Erreur analyse: {e}")
            return {
                'success': False,
                'error': str(e)
            }
    
    def _get_top_suspicious_features(self, features):
        """Identifier les indicateurs suspects les plus importants"""
        indicators = []
        
        if features.get('suspicious_keyword_count', 0) > 2:
            indicators.append(f"Mots-clés suspects: {features['suspicious_keyword_count']}")
        
        if features.get('spf_pass', 1) == 0:
            indicators.append("Échec SPF")
        
        if features.get('dkim_pass', 1) == 0:
            indicators.append("Échec DKIM")
        
        if features.get('has_ip_address_url', 0) == 1:
            indicators.append("URL avec adresse IP")
        
        if features.get('url_with_at_symbol', 0) == 1:
            indicators.append("URL avec symbole @")
        
        if features.get('shortened_url_count', 0) > 0:
            indicators.append(f"URLs raccourcies: {features['shortened_url_count']}")
        
        if features.get('uppercase_ratio', 0) > 0.5:
            indicators.append("Trop de majuscules")
        
        if features.get('exclamation_count', 0) > 3:
            indicators.append(f"Trop d'exclamations: {features['exclamation_count']}")
        
        return indicators if indicators else ["Aucun indicateur critique détecté"]

# ============================================
# INITIALISATION AGENT
# ============================================
try:
    BASE_DIR = os.path.dirname(os.path.abspath(__file__))
    agent = EmailSecurityAgent(model_dir=os.path.join(BASE_DIR, "models"))
    logger.info("✓ Agent IA initialisé avec succès")
except Exception as e:
    logger.error(f"❌ Erreur initialisation agent: {e}")
    agent = None

# ============================================
# ROUTES API
# ============================================

@app.route('/')
def index():
    """Page d'accueil"""
    return render_template('email_security.html')

@app.route('/api/health', methods=['GET'])
def health_check():
    """Vérifier l'état du service"""
    if agent is None:
        return jsonify({
            'status': 'error',
            'message': 'Agent IA non initialisé'
        }), 500
    
    return jsonify({
        'status': 'ok',
        'model': agent.metadata.get('best_model', 'Unknown'),
        'f1_score': agent.metadata.get('best_f1', 0),
        'n_features': agent.metadata.get('n_features', 0),
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/analyze', methods=['POST'])
def analyze_email():
    """
    Analyser un email
    
    Body JSON:
    {
        "from_address": "sender@example.com",
        "subject": "Email subject",
        "body_plain": "Email content...",
        "spf_result": "pass",
        "dkim_result": "pass"
    }
    """
    if agent is None:
        return jsonify({
            'success': False,
            'error': 'Agent IA non disponible'
        }), 500
    
    try:
        email_data = request.get_json()
        
        if not email_data:
            return jsonify({
                'success': False,
                'error': 'Données JSON requises'
            }), 400
        
        # Analyse
        result = agent.analyze_email(email_data)
        
        # Log
        logger.info(f"Analyse - Décision: {result.get('decision')}, Confiance: {result.get('confidence', 0):.2f}")
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Erreur API analyze: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/batch-analyze', methods=['POST'])
def batch_analyze():
    """
    Analyser plusieurs emails en batch
    
    Body JSON:
    {
        "emails": [
            {...email1...},
            {...email2...}
        ]
    }
    """
    if agent is None:
        return jsonify({
            'success': False,
            'error': 'Agent IA non disponible'
        }), 500
    
    try:
        data = request.get_json()
        emails = data.get('emails', [])
        
        if not emails:
            return jsonify({
                'success': False,
                'error': 'Liste emails requise'
            }), 400
        
        results = []
        for email_data in emails:
            result = agent.analyze_email(email_data)
            results.append(result)
        
        # Statistiques
        stats = {
            'total': len(results),
            'phishing': sum(1 for r in results if r.get('decision') == 'PHISHING'),
            'suspicious': sum(1 for r in results if r.get('decision') == 'SUSPICIOUS'),
            'safe': sum(1 for r in results if r.get('decision') == 'SAFE')
        }
        
        return jsonify({
            'success': True,
            'results': results,
            'statistics': stats
        })
        
    except Exception as e:
        logger.error(f"Erreur batch analyze: {e}")
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500

@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Obtenir les statistiques du modèle"""
    if agent is None:
        return jsonify({
            'success': False,
            'error': 'Agent IA non disponible'
        }), 500
    
    return jsonify({
        'success': True,
        'model_info': {
            'name': agent.metadata.get('best_model'),
            'f1_score': agent.metadata.get('best_f1'),
            'precision': agent.metadata.get('best_precision'),
            'recall': agent.metadata.get('best_recall'),
            'roc_auc': agent.metadata.get('best_roc_auc'),
            'train_size': agent.metadata.get('train_size'),
            'test_size': agent.metadata.get('test_size'),
            'n_features': agent.metadata.get('n_features')
        },
        'confusion_matrix': agent.metadata.get('confusion_matrix', {}),
        'timestamp': agent.metadata.get('timestamp')
    })

# ============================================
# LANCEMENT
# ============================================
if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('DEBUG', 'False') == 'True'
    
    logger.info(f"🚀 Démarrage serveur sur port {port}")
    app.run(host='0.0.0.0', port=port, debug=debug)