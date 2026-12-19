####################################################################################################
# SCRIPT R : ADRESSAGE IP ET ANALYSE DES SOUS-RESEAUX
# Auteur : MUHINDO KISUMBA Abdiel
# Langage : R
# Objet : Calcul, analyse et planification d'adressage IPv4
####################################################################################################

# ================================================================================================
# 1. PARAMETRES DU RESEAU
# ================================================================================================

ip_reseau <- "192.168.10.0"
prefixe <- 24

# Conversion du préfixe CIDR en masque
masque_cidr <- function(prefixe) {
  bits <- c(rep(1, prefixe), rep(0, 32 - prefixe))
  octets <- sapply(1:4, function(i) {
    sum(bits[((i - 1) * 8 + 1):(i * 8)] * 2^(7:0))
  })
  paste(octets, collapse = ".")
}

masque <- masque_cidr(prefixe)

cat("============================================================\n")
cat("ANALYSE DU RESEAU\n")
cat("============================================================\n")
cat("Adresse réseau :", ip_reseau, "\n")
cat("Préfixe CIDR   : /", prefixe, "\n", sep = "")
cat("Masque réseau  :", masque, "\n")


# ================================================================================================
# 2. FONCTIONS DE CONVERSION IPv4
# ================================================================================================

ip_to_int <- function(ip) {
  octets <- as.numeric(strsplit(ip, "\\.")[[1]])
  
  if (length(octets) != 4 || any(is.na(octets)) ||
      any(octets < 0 | octets > 255)) {
    stop("Adresse IPv4 invalide.")
  }
  
  sum(octets * 256^(3:0))
}

int_to_ip <- function(x) {
  if (x < 0 || x > 4294967295) {
    stop("Entier IPv4 hors limites.")
  }
  
  octets <- c(
    floor(x / 256^3),
    floor(x %% 256^3 / 256^2),
    floor(x %% 256^2 / 256),
    x %% 256
  )
  
  paste(as.integer(octets), collapse = ".")
}


# ================================================================================================
# 3. CALCUL DU MASQUE
# ================================================================================================

calculer_masque <- function(prefixe) {
  
  if (prefixe < 0 || prefixe > 32) {
    stop("Le préfixe doit être compris entre 0 et 32.")
  }
  
  bits <- c(rep(1, prefixe), rep(0, 32 - prefixe))
  
  octets <- sapply(1:4, function(i) {
    sum(bits[((i - 1) * 8 + 1):(i * 8)] * 2^(7:0))
  })
  
  paste(octets, collapse = ".")
}


# ================================================================================================
# 4. CALCUL DES INFORMATIONS DU RESEAU
# ================================================================================================

calculer_reseau <- function(ip, prefixe) {
  
  ip_int <- ip_to_int(ip)
  
  masque_int <- if (prefixe == 0) {
    0
  } else {
    bitwAnd(4294967295, bitwNot(2^(32 - prefixe) - 1))
  }
  
  adresse_reseau_int <- bitwAnd(ip_int, masque_int)
  
  adresse_broadcast_int <- if (prefixe == 32) {
    adresse_reseau_int
  } else {
    adresse_reseau_int + 2^(32 - prefixe) - 1
  }
  
  nombre_adresses <- 2^(32 - prefixe)
  
  if (prefixe <= 30) {
    nombre_hotes <- nombre_adresses - 2
    premiere_adresse <- adresse_reseau_int + 1
    derniere_adresse <- adresse_broadcast_int - 1
  } else if (prefixe == 31) {
    nombre_hotes <- 2
    premiere_adresse <- adresse_reseau_int
    derniere_adresse <- adresse_broadcast_int
  } else {
    nombre_hotes <- 1
    premiere_adresse <- adresse_reseau_int
    derniere_adresse <- adresse_reseau_int
  }
  
  data.frame(
    adresse_ip = ip,
    cidr = paste0("/", prefixe),
    masque = calculer_masque(prefixe),
    adresse_reseau = int_to_ip(adresse_reseau_int),
    premiere_adresse_hote = int_to_ip(premiere_adresse),
    derniere_adresse_hote = int_to_ip(derniere_adresse),
    broadcast = int_to_ip(adresse_broadcast_int),
    nombre_adresses = nombre_adresses,
    nombre_hotes = nombre_hotes,
    stringsAsFactors = FALSE
  )
}


# ================================================================================================
# 5. ANALYSE DU RESEAU
# ================================================================================================

resultat <- calculer_reseau(ip_reseau, prefixe)

print(resultat)


# ================================================================================================
# 6. CLASSIFICATION DES ADRESSES IPv4
# ================================================================================================

classe_ip <- function(ip) {
  
  premier_octet <- as.numeric(strsplit(ip, "\\.")[[1]][1])
  
  if (premier_octet >= 1 && premier_octet <= 126) {
    return("Classe A")
  }
  
  if (premier_octet >= 128 && premier_octet <= 191) {
    return("Classe B")
  }
  
  if (premier_octet >= 192 && premier_octet <= 223) {
    return("Classe C")
  }
  
  if (premier_octet >= 224 && premier_octet <= 239) {
    return("Classe D - Multicast")
  }
  
  if (premier_octet >= 240 && premier_octet <= 255) {
    return("Classe E - Reservee")
  }
  
  return("Adresse invalide ou speciale")
}

cat("\nClasse de l'adresse :", classe_ip(ip_reseau), "\n")


# ================================================================================================
# 7. DETECTION DES ADRESSES PRIVEES
# ================================================================================================

est_ip_privee <- function(ip) {
  
  octets <- as.numeric(strsplit(ip, "\\.")[[1]])
  
  if (octets[1] == 10) {
    return(TRUE)
  }
  
  if (octets[1] == 172 && octets[2] >= 16 && octets[2] <= 31) {
    return(TRUE)
  }
  
  if (octets[1] == 192 && octets[2] == 168) {
    return(TRUE)
  }
  
  return(FALSE)
}

cat("Adresse privee :", est_ip_privee(ip_reseau), "\n")


# ================================================================================================
# 8. CALCUL DU NOMBRE DE SOUS-RESEAUX
# ================================================================================================

calculer_sous_reseaux <- function(prefixe_initial, prefixe_final) {
  
  if (prefixe_final < prefixe_initial) {
    stop("Le prefixe final doit etre superieur ou egal au prefixe initial.")
  }
  
  difference <- prefixe_final - prefixe_initial
  
  nombre <- 2^difference
  
  return(nombre)
}

prefixe_initial <- 24
prefixe_final <- 26

nombre_sous_reseaux <- calculer_sous_reseaux(
  prefixe_initial,
  prefixe_final
)

cat("\nNombre de sous-reseaux :", nombre_sous_reseaux, "\n")


# ================================================================================================
# 9. GENERATION DES SOUS-RESEAUX
# ================================================================================================

generer_sous_reseaux <- function(ip, prefixe_initial, nouveau_prefixe) {
  
  if (nouveau_prefixe < prefixe_initial) {
    stop("Le nouveau prefixe doit etre superieur ou egal au prefixe initial.")
  }
  
  ip_int <- ip_to_int(ip)
  
  masque_initial <- if (prefixe_initial == 0) {
    0
  } else {
    2^32 - 2^(32 - prefixe_initial)
  }
  
  reseau_initial <- floor(ip_int / 2^(32 - prefixe_initial)) *
    2^(32 - prefixe_initial)
  
  taille_sous_reseau <- 2^(32 - nouveau_prefixe)
  nombre_sous_reseaux <- 2^(nouveau_prefixe - prefixe_initial)
  
  resultat <- data.frame(
    sous_reseau = integer(nombre_sous_reseaux),
    adresse_reseau = character(nombre_sous_reseaux),
    premiere_adresse = character(nombre_sous_reseaux),
    derniere_adresse = character(nombre_sous_reseaux),
    broadcast = character(nombre_sous_reseaux),
    masque = character(nombre_sous_reseaux),
    hôtes = numeric(nombre_sous_reseaux),
    stringsAsFactors = FALSE
  )
  
  for (i in 0:(nombre_sous_reseaux - 1)) {
    
    debut <- reseau_initial + i * taille_sous_reseau
    fin <- debut + taille_sous_reseau - 1
    
    if (nouveau_prefixe <= 30) {
      premiere <- debut + 1
      derniere <- fin - 1
      hotes <- taille_sous_reseau - 2
    } else {
      premiere <- debut
      derniere <- fin
      hotes <- taille_sous_reseau
    }
    
    resultat[i + 1, ] <- list(
      i + 1,
      int_to_ip(debut),
      int_to_ip(premiere),
      int_to_ip(derniere),
      int_to_ip(fin),
      calculer_masque(nouveau_prefixe),
      hotes
    )
  }
  
  resultat
}


# ================================================================================================
# 10. EXEMPLE DE SUBNETTING
# ================================================================================================

sous_reseaux <- generer_sous_reseaux(
  "192.168.10.0",
  24,
  26
)

cat("\n============================================================\n")
cat("SOUS-RESEAUX /26\n")
cat("============================================================\n")

print(sous_reseaux)


# ================================================================================================
# 11. PLAN D'ADRESSAGE POUR UNE ENTREPRISE
# ================================================================================================

plan_adressage <- data.frame(
  service = c(
    "Administration",
    "Personnel",
    "Invites",
    "Imprimantes",
    "Serveurs",
    "VoIP",
    "Videosurveillance",
    "Management"
  ),
  
  vlan = c(
    10,
    20,
    30,
    40,
    50,
    60,
    70,
    80
  ),
  
  reseau = c(
    "192.168.10.0/24",
    "192.168.20.0/24",
    "192.168.30.0/24",
    "192.168.40.0/24",
    "192.168.50.0/24",
    "192.168.60.0/24",
    "192.168.70.0/24",
    "192.168.80.0/24"
  ),
  
  passerelle = c(
    "192.168.10.1",
    "192.168.20.1",
    "192.168.30.1",
    "192.168.40.1",
    "192.168.50.1",
    "192.168.60.1",
    "192.168.70.1",
    "192.168.80.1"
  ),
  
  plage_dhcp = c(
    "192.168.10.10 - 192.168.10.254",
    "192.168.20.10 - 192.168.20.254",
    "192.168.30.10 - 192.168.30.254",
    "192.168.40.10 - 192.168.40.254",
    "192.168.50.10 - 192.168.50.254",
    "192.168.60.10 - 192.168.60.254",
    "192.168.70.10 - 192.168.70.254",
    "192.168.80.10 - 192.168.80.254"
  ),
  
  stringsAsFactors = FALSE
)

cat("\n============================================================\n")
cat("PLAN D'ADRESSAGE IP\n")
cat("============================================================\n")

print(plan_adressage)


# ================================================================================================
# 12. CALCUL AUTOMATIQUE DES PLAGES IP
# ================================================================================================

generer_plage_ip <- function(ip, prefixe) {
  
  informations <- calculer_reseau(ip, prefixe)
  
  debut <- ip_to_int(informations$adresse_reseau)
  fin <- ip_to_int(informations$broadcast)
  
  if (prefixe <= 30) {
    debut <- debut + 1
    fin <- fin - 1
  }
  
  adresses <- sapply(debut:fin, int_to_ip)
  
  return(adresses)
}

plage <- generer_plage_ip("192.168.10.0", 29)

cat("\n============================================================\n")
cat("PLAGE D'ADRESSES /29\n")
cat("============================================================\n")

print(plage)


# ================================================================================================
# 13. VERIFICATION D'APPARTENANCE A UN RESEAU
# ================================================================================================

appartient_reseau <- function(ip, reseau, prefixe) {
  
  ip_int <- ip_to_int(ip)
  reseau_int <- ip_to_int(reseau)
  
  taille <- 2^(32 - prefixe)
  
  debut <- floor(reseau_int / taille) * taille
  fin <- debut + taille - 1
  
  return(ip_int >= debut && ip_int <= fin)
}

adresse_test <- "192.168.10.25"

cat("\nAdresse test :", adresse_test, "\n")

cat(
  "Appartient au reseau 192.168.10.0/24 :",
  appartient_reseau(
    adresse_test,
    "192.168.10.0",
    24
  ),
  "\n"
)


# ================================================================================================
# 14. DETECTION DU TYPE D'ADRESSE
# ================================================================================================

type_adresse <- function(ip) {
  
  octets <- as.numeric(strsplit(ip, "\\.")[[1]])
  
  if (octets[1] == 10 ||
      (octets[1] == 172 && octets[2] >= 16 && octets[2] <= 31) ||
      (octets[1] == 192 && octets[2] == 168)) {
    
    return("Adresse privee")
  }
  
  if (octets[1] == 127) {
    return("Loopback")
  }
  
  if (octets[1] >= 224 && octets[1] <= 239) {
    return("Multicast")
  }
  
  if (octets[1] == 169 && octets[2] == 254) {
    return("APIPA")
  }
  
  return("Adresse publique")
}


adresses_test <- c(
  "192.168.1.10",
  "10.0.0.15",
  "172.16.20.5",
  "8.8.8.8",
  "127.0.0.1",
  "224.0.0.1",
  "169.254.10.5"
)

classification <- data.frame(
  adresse_ip = adresses_test,
  type = sapply(adresses_test, type_adresse),
  classe = sapply(adresses_test, classe_ip),
  stringsAsFactors = FALSE
)

cat("\n============================================================\n")
cat("CLASSIFICATION DES ADRESSES IP\n")
cat("============================================================\n")

print(classification)


# ================================================================================================
# 15. CALCUL VLSM
# ================================================================================================

calculer_vlsm <- function(hotes_requis) {
  
  bits_hotes <- ceiling(log2(hotes_requis + 2))
  prefixe <- 32 - bits_hotes
  
  nombre_adresses <- 2^bits_hotes
  hotes_utilisables <- nombre_adresses - 2
  
  data.frame(
    hotes_requis = hotes_requis,
    prefixe = paste0("/", prefixe),
    masque = calculer_masque(prefixe),
    nombre_adresses = nombre_adresses,
    hotes_utilisables = hotes_utilisables,
    stringsAsFactors = FALSE
  )
}

besoins <- c(
  100,
  50,
  25,
  10,
  5,
  2
)

vlsm <- do.call(
  rbind,
  lapply(besoins, calculer_vlsm)
)

cat("\n============================================================\n")
cat("CALCUL VLSM\n")
cat("============================================================\n")

print(vlsm)


# ================================================================================================
# 16. PLAN VLSM POUR UNE INFRASTRUCTURE
# ================================================================================================

vlsm_plan <- data.frame(
  departement = c(
    "Informatique",
    "Administration",
    "Personnel",
    "Comptabilite",
    "Direction",
    "Routeur"
  ),
  
  hotes_requis = c(
    100,
    50,
    25,
    10,
    5,
    2
  ),
  
  prefixe = c(
    "/25",
    "/26",
    "/27",
    "/28",
    "/29",
    "/30"
  ),
  
  masque = c(
    "255.255.255.128",
    "255.255.255.192",
    "255.255.255.224",
    "255.255.255.240",
    "255.255.255.248",
    "255.255.255.252"
  ),
  
  stringsAsFactors = FALSE
)

cat("\n============================================================\n")
cat("PLAN VLSM\n")
cat("============================================================\n")

print(vlsm_plan)


# ================================================================================================
# 17. GENERATION D'UN RAPPORT COMPLET
# ================================================================================================

rapport_adressage <- function(ip, prefixe) {
  
  informations <- calculer_reseau(ip, prefixe)
  
  cat("\n")
  cat("============================================================\n")
  cat("RAPPORT D'ADRESSAGE IP\n")
  cat("============================================================\n")
  cat("Adresse IP              :", ip, "\n")
  cat("Classe                  :", classe_ip(ip), "\n")
  cat("Adresse privee         :", est_ip_privee(ip), "\n")
  cat("CIDR                    : /", prefixe, "\n", sep = "")
  cat("Masque                  :", informations$masque, "\n")
  cat("Adresse reseau          :", informations$adresse_reseau, "\n")
  cat("Premiere adresse hote  :", informations$premiere_adresse_hote, "\n")
  cat("Derniere adresse hote  :", informations$derniere_adresse_hote, "\n")
  cat("Adresse broadcast       :", informations$broadcast, "\n")
  cat("Nombre total adresses  :", informations$nombre_adresses, "\n")
  cat("Nombre d'hotes         :", informations$nombre_hotes, "\n")
  cat("============================================================\n")
}

rapport_adressage(
  "192.168.10.50",
  24
)


# ================================================================================================
# 18. EXEMPLE D'ADRESSAGE D'UNE INFRASTRUCTURE RESEAU
# ================================================================================================

equipements <- data.frame(
  equipement = c(
    "Routeur principal",
    "Routeur secondaire",
    "Serveur DHCP",
    "Serveur DNS",
    "Serveur Web",
    "Serveur Base de donnees",
    "Switch principal",
    "Switch secondaire",
    "Point acces WiFi"
  ),
  
  adresse_ip = c(
    "192.168.10.1",
    "192.168.10.2",
    "192.168.10.10",
    "192.168.10.11",
    "192.168.10.12",
    "192.168.10.13",
    "192.168.10.20",
    "192.168.10.21",
    "192.168.10.30"
  ),
  
  masque = rep(
    "255.255.255.0",
    9
  ),
  
  passerelle = rep(
    "192.168.10.1",
    9
  ),
  
  stringsAsFactors = FALSE
)

cat("\n============================================================\n")
cat("ADRESSAGE DES EQUIPEMENTS\n")
cat("============================================================\n")

print(equipements)


# ================================================================================================
# 19. VERIFICATION D'UNE LISTE D'ADRESSES IP
# ================================================================================================

verifier_ip <- function(ip) {
  
  octets <- strsplit(ip, "\\.")[[1]]
  
  if (length(octets) != 4) {
    return(FALSE)
  }
  
  valeurs <- suppressWarnings(as.numeric(octets))
  
  if (any(is.na(valeurs))) {
    return(FALSE)
  }
  
  if (any(valeurs < 0 | valeurs > 255)) {
    return(FALSE)
  }
  
  return(TRUE)
}

liste_ip <- c(
  "192.168.1.1",
  "10.0.0.1",
  "172.16.1.10",
  "192.168.1.256",
  "300.10.10.1",
  "8.8.8.8"
)

verification <- data.frame(
  adresse_ip = liste_ip,
  valide = sapply(liste_ip, verifier_ip),
  stringsAsFactors = FALSE
)

cat("\n============================================================\n")
cat("VERIFICATION DES ADRESSES IP\n")
cat("============================================================\n")

print(verification)


# ================================================================================================
# 20. EXEMPLE FINAL
# ================================================================================================

cat("\n")
cat("============================================================\n")
cat("FIN DU SCRIPT D'ADRESSAGE IP\n")
cat("Auteur : MUHINDO KISUMBA Abdiel\n")
cat("============================================================\n")