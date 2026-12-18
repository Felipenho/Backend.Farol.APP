-- Semente MINIMA da suite da API (A18) - aplicada pelo conftest no banco
-- descartavel, DEPOIS de todo o DDL. E o que os endpoints de LEITURA pressupoem
-- existir: 1 fonte ativa, 1 cadeia completa de catalogo (instancia -> banco ->
-- esquema -> objeto -> colunas), 1 execucao CONCLUIDA e 1 candidato de PII.
-- Sem isso a suite so passava contra um lab JA COLETADO - e "catalogo vazio"
-- era indistinguivel de regressao (16 falsas falhas registradas em 2026-08-17).
--
-- Nomes escolhidos com intencao: o objeto 'FonteDados' garante resultado para o
-- teste de busca (q=Fonte); a coluna 'cpf_cliente' e o candidato dao materia
-- para curadoria e marcacao.

DECLARE @FonteId INT, @ExecId BIGINT, @ExecHistId BIGINT,
        @InstId INT, @BancoId INT,
        @EsqId INT, @EsqInativoId INT, @ObjId BIGINT, @OutroObjId BIGINT,
        @OrigemObjId BIGINT, @ConsumidorObjId BIGINT, @FanoutObjId BIGINT,
        @ObjInativo BIGINT, @ObjAncestralInativo BIGINT,
        @Col1 BIGINT, @Col2 BIGINT, @Col3 BIGINT, @OutraCol BIGINT,
        @ColInativa BIGINT, @ColNova BIGINT,
        @IndiceAlpha BIGINT, @IndiceZeta BIGINT, @IndiceObsoleto BIGINT,
        @RestricaoFk BIGINT;

INSERT INTO ctrl.Fonte (TipoFonte, NomeFonte, NomeServidor, Ambiente)
VALUES ('SQLSERVER', N'suite-base', N'suite-host,1433', 'DEV');
SET @FonteId = SCOPE_IDENTITY();

EXEC ctrl.sp_IniciarExecucao @FonteId = @FonteId, @Dominio = 'CATALOGO',
                             @NomeColetor = N'seed-suite', @ExecucaoId = @ExecId OUTPUT;

INSERT INTO cat.Instancia (FonteId, NomeServidor, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@FonteId, N'suite-host,1433', HASHBYTES('SHA2_256', N'seed-instancia'), @ExecId, @ExecId);
SET @InstId = SCOPE_IDENTITY();

INSERT INTO cat.BancoDados (InstanciaId, NomeBanco, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@InstId, N'SuiteBanco', HASHBYTES('SHA2_256', N'seed-banco'), @ExecId, @ExecId);
SET @BancoId = SCOPE_IDENTITY();

INSERT INTO cat.Esquema (BancoDadosId, NomeEsquema, HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@BancoId, N'dbo', HASHBYTES('SHA2_256', N'seed-esquema'), @ExecId, @ExecId);
SET @EsqId = SCOPE_IDENTITY();

-- Reproduz o intervalo entre a desativacao de um ancestral e a reconciliacao
-- dos filhos: o objeto segue ativo, mas nao pertence mais ao catalogo publicado.
INSERT INTO cat.Esquema (BancoDadosId, NomeEsquema, HashLinha,
                         PrimeiraExecucaoId, UltimaExecucaoId, EstaPresente)
VALUES (@BancoId, N'zz_inativo', HASHBYTES('SHA2_256', N'seed-esquema-inativo'),
        @ExecId, @ExecId, 0);
SET @EsqInativoId = SCOPE_IDENTITY();

INSERT INTO cat.Objeto (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, Descricao,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@EsqId, 1001, N'FonteDados', 'U ', N'Ativo com marcador-descritivo-exclusivo',
        HASHBYTES('SHA2_256', N'seed-objeto'), @ExecId, @ExecId);
SET @ObjId = SCOPE_IDENTITY();

-- O nome do segundo objeto imita o prefixo de uma coluna do primeiro. O endpoint
-- deve isola-lo pelo ObjetoId publicado, nunca inferir identidade pelo nome.
INSERT INTO cat.Objeto (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, Descricao,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@EsqId, 1002, N'FonteDados.coluna_outro', 'U ', N'Ativo adversarial de outra identidade',
        HASHBYTES('SHA2_256', N'seed-outro-objeto'), @ExecId, @ExecId);
SET @OutroObjId = SCOPE_IDENTITY();

INSERT INTO cat.Objeto (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, Descricao,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@EsqId, 1003, N'OrigemDados', 'U ', N'Origem de segundo nivel da linhagem',
        HASHBYTES('SHA2_256', N'seed-origem-linhagem'), @ExecId, @ExecId);
SET @OrigemObjId = SCOPE_IDENTITY();

INSERT INTO cat.Objeto (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, Descricao,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@EsqId, 1004, N'RelatorioDados', 'V ', N'Consumidor direto da linhagem',
        HASHBYTES('SHA2_256', N'seed-consumidor-linhagem'), @ExecId, @ExecId);
SET @ConsumidorObjId = SCOPE_IDENTITY();

INSERT INTO cat.Objeto (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, Descricao,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@EsqId, 1005, N'ZFanoutLinhagem', 'V ', N'Fixture do teto do grafo de linhagem',
        HASHBYTES('SHA2_256', N'seed-fanout-linhagem'), @ExecId, @ExecId);
SET @FanoutObjId = SCOPE_IDENTITY();

INSERT INTO cat.Objeto (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, Descricao,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId, EstaPresente)
VALUES (@EsqId, 1099, N'ObjetoInativo', 'U ', N'Alvo obsoleto da suite',
        HASHBYTES('SHA2_256', N'seed-objeto-inativo'), @ExecId, @ExecId, 1);
SET @ObjInativo = SCOPE_IDENTITY();

INSERT INTO cat.Objeto (EsquemaId, ObjetoIdOrigem, NomeObjeto, TipoObjeto, Descricao,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId, EstaPresente)
VALUES (@EsqInativoId, 1100, N'ObjetoSobEsquemaInativo', 'U ',
        N'Alvo ativo sob ancestral obsoleto da suite',
        HASHBYTES('SHA2_256', N'seed-objeto-ancestral-inativo'), @ExecId, @ExecId, 1);
SET @ObjAncestralInativo = SCOPE_IDENTITY();

-- Prova de contrato da busca: estes tres caracteres sao literais, nao
-- metacaracteres expostos do LIKE do SQL Server. A ordem de insercao 3, 1, 2
-- tambem e deliberada: o contrato de /colunas deve ordenar por PosicaoOrdinal,
-- sem passar por coincidencia da identidade/ordem fisica.
INSERT INTO cat.Coluna (ObjetoId, NomeColuna, PosicaoOrdinal, TipoDado,
                        TamanhoMaximo, EstaMascarada, TipoCriptografia,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@ObjId, N'literal%_marcador[ab]ertura', 3, NULL, NULL, NULL, NULL,
        HASHBYTES('SHA2_256', N'seed-col3'), @ExecId, @ExecId);
SET @Col3 = SCOPE_IDENTITY();

INSERT INTO cat.Coluna (ObjetoId, NomeColuna, PosicaoOrdinal, TipoDado,
                        TamanhoMaximo, EstaMascarada, TipoCriptografia,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@ObjId, N'cpf_cliente', 1, N'char', 11, 1, 2,
        HASHBYTES('SHA2_256', N'seed-col1'), @ExecId, @ExecId);
SET @Col1 = SCOPE_IDENTITY();

INSERT INTO cat.Coluna (ObjetoId, NomeColuna, PosicaoOrdinal, TipoDado,
                        TamanhoMaximo, EstaMascarada, TipoCriptografia,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@ObjId, N'descricao_registro', 2, N'nvarchar', 400, 0, NULL,
        HASHBYTES('SHA2_256', N'seed-col2'), @ExecId, @ExecId);
SET @Col2 = SCOPE_IDENTITY();

INSERT INTO cat.Coluna (ObjetoId, NomeColuna, PosicaoOrdinal, TipoDado,
                        TamanhoMaximo, EstaMascarada, TipoCriptografia,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES (@OutroObjId, N'cpf_cliente', 1, N'varchar', 14, 0, NULL,
        HASHBYTES('SHA2_256', N'seed-outra-coluna'), @ExecId, @ExecId);
SET @OutraCol = SCOPE_IDENTITY();

INSERT INTO cat.Coluna (ObjetoId, NomeColuna, PosicaoOrdinal, TipoDado,
                        HashLinha, PrimeiraExecucaoId, UltimaExecucaoId, EstaPresente)
VALUES (@ObjId, N'coluna_inativa', 99, N'int',
        HASHBYTES('SHA2_256', N'seed-coluna-inativa'), @ExecId, @ExecId, 1);
SET @ColInativa = SCOPE_IDENTITY();

-- Estrutura em ordem fisica diferente da ordem publica. Assim a suite prova o
-- ORDER BY do endpoint e nao a ordem das identidades. As linhas inativas
-- caracterizam que as views pub.* nao podem ressuscitar estrutura obsoleta.
INSERT INTO cat.Indice
    (ObjetoId, IndiceIdOrigem, NomeIndice, DescricaoTipoIndice, EhUnico,
     EhChavePrimaria, EhRestricaoUnica, DefinicaoFiltro, EstaDesabilitado,
     HashLinha, PrimeiraExecucaoId, UltimaExecucaoId, EstaPresente)
VALUES
    (@ObjId, 9, N'IX_Zeta', N'NONCLUSTERED', 0, 0, 0,
     N'[cpf_cliente] IS NOT NULL', 1,
     HASHBYTES('SHA2_256', N'seed-ix-zeta'), @ExecId, @ExecId, 1),
    (@ObjId, 7, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
     HASHBYTES('SHA2_256', N'seed-ix-sem-nome'), @ExecId, @ExecId, 1),
    (@ObjId, 4, N'IX_Alpha', N'NONCLUSTERED', 1, 1, 0, NULL, 0,
     HASHBYTES('SHA2_256', N'seed-ix-alpha'), @ExecId, @ExecId, 1),
    (@ObjId, 99, N'IX_Obsoleto', N'NONCLUSTERED', 0, 0, 0, NULL, 0,
     HASHBYTES('SHA2_256', N'seed-ix-obsoleto'), @ExecId, @ExecId, 0);

SELECT @IndiceAlpha = IndiceId FROM cat.Indice
WHERE ObjetoId = @ObjId AND NomeIndice = N'IX_Alpha';
SELECT @IndiceZeta = IndiceId FROM cat.Indice
WHERE ObjetoId = @ObjId AND NomeIndice = N'IX_Zeta';
SELECT @IndiceObsoleto = IndiceId FROM cat.Indice
WHERE ObjetoId = @ObjId AND NomeIndice = N'IX_Obsoleto';

-- Indice composto inserido fora da ordem publica: chaves antes das incluidas,
-- e OrdemChave=0 na incluida reproduz sys.index_columns. A direcao nao
-- aplicavel permanece NULL. Vinculo/pai inativos e coluna de outro objeto
-- exercitam filtros independentes da view publica.
INSERT INTO cat.ColunaIndice
    (IndiceId, ColunaId, OrdemChave, EhIncluida, EhDescendente,
     UltimaExecucaoId, EstaPresente)
VALUES
    (@IndiceAlpha, @Col2, 2, 0, 1, @ExecId, 1),
    (@IndiceAlpha, @Col3, 0, 1, NULL, @ExecId, 1),
    (@IndiceAlpha, @Col1, 1, 0, 0, @ExecId, 1),
    (@IndiceZeta, @OutraCol, 1, 0, 0, @ExecId, 1),
    (@IndiceZeta, @ColInativa, 2, 0, 0, @ExecId, 0),
    (@IndiceObsoleto, @Col1, 1, 0, 0, @ExecId, 1);

INSERT INTO cat.Restricao
    (ObjetoId, NomeRestricao, TipoRestricao, Definicao, ObjetoReferenciadoId,
     AcaoExclusao, AcaoAtualizacao, EstaDesabilitado, HashLinha,
     PrimeiraExecucaoId, UltimaExecucaoId, EstaPresente)
VALUES
    (@ObjId, N'PK_FonteDados', 'PK', NULL, NULL, NULL, NULL, 0,
     HASHBYTES('SHA2_256', N'seed-rest-pk'), @ExecId, @ExecId, 1),
    (@ObjId, N'FK_FonteDados_Parent', 'FK', NULL, @ObjId,
     N'NO_ACTION', N'CASCADE', 0,
     HASHBYTES('SHA2_256', N'seed-rest-fk'), @ExecId, @ExecId, 1),
    (@ObjId, N'CK_FonteDados_Ativo', 'CHECK', N'[ativo]=(1)', NULL,
     NULL, NULL, 1,
     HASHBYTES('SHA2_256', N'seed-rest-check'), @ExecId, @ExecId, 1),
    (@ObjId, N'CK_Obsoleta', 'CHECK', N'[removida]=(0)', NULL,
     NULL, NULL, 0,
     HASHBYTES('SHA2_256', N'seed-rest-obsoleta'), @ExecId, @ExecId, 0);

SELECT @RestricaoFk = RestricaoId FROM cat.Restricao
WHERE ObjetoId = @ObjId AND NomeRestricao = N'FK_FonteDados_Parent';

-- FK composta inserida fora da ordem ordinal. A terceira coluna preserva o id
-- externo ainda nao resolvido e publica nome NULL. Coluna de outro objeto e
-- vinculo inativo nao podem vazar na ficha deste ativo.
INSERT INTO cat.ColunaChaveEstrangeira
    (RestricaoId, ColunaFilhaId, ColunaReferenciadaId, PosicaoOrdinal,
     UltimaExecucaoId, EstaPresente)
VALUES
    (@RestricaoFk, @Col2, @Col1, 2, @ExecId, 1),
    (@RestricaoFk, @Col3, 999999999, NULL, @ExecId, 1),
    (@RestricaoFk, @Col1, @Col2, 1, @ExecId, 1),
    (@RestricaoFk, @OutraCol, @Col1, 3, @ExecId, 1),
    (@RestricaoFk, @ColInativa, @Col1, 4, @ExecId, 0);

-- Classificacao em ordem fisica adversarial. O rotulo inativo deve desaparecer;
-- a coluna sem tipo e sem indicador de mascara preserva NULL em vez de inventar
-- uma resposta. A coluna homonima do outro objeto prova o isolamento pelo id.
INSERT INTO clsf.RotuloSensibilidade
    (ColunaId, NomeRotulo, TipoInformacao, NivelSensibilidade, HashLinha,
     PrimeiraExecucaoId, UltimaExecucaoId, EstaPresente)
VALUES
    (@Col3, N'Obsoleto', N'Teste inativo', N'LOW',
     HASHBYTES('SHA2_256', N'seed-rotulo-inativo'), @ExecId, @ExecId, 0),
    (@OutraCol, N'Confidencial', N'Outro objeto', N'MEDIUM',
     HASHBYTES('SHA2_256', N'seed-rotulo-outro'), @ExecId, @ExecId, 1),
    (@Col1, N'Altamente confidencial', N'Identificador pessoal', N'HIGH',
     HASHBYTES('SHA2_256', N'seed-rotulo-cpf'), @ExecId, @ExecId, 1);

INSERT INTO clsf.MarcacaoCatalogo
    (ObjetoId, ColunaId, DominioDado, CategoriaLgpd, BaseLegal,
     ResponsavelDado, PoliticaRetencao, Observacoes, AtualizadoPor)
VALUES
    (@ObjId, NULL, N'Clientes', 'PESSOAL', N'Execucao de contrato',
     N'dpo@teste', N'5 anos', N'   ', N'curador@teste'),
    (NULL, @Col1, N'Cadastro', 'SENSIVEL', N'Protecao da vida',
     N'steward@teste', N'10 anos', N'Revisao manual', N'curador@teste'),
    -- Estado legado: a API antiga aceitava uma marcacao sem conteudo. A linha
    -- fica no ledger, mas nao pode aparecer como classificacao nem cobertura.
    (NULL, @OutraCol, N'   ', NULL, N'', NULL, NULL, N'  ', NULL),
    (@OutroObjId, NULL, N' ', NULL, N'', NULL, NULL, N'   ', NULL),
    (NULL, @ColInativa, NULL, NULL, NULL, NULL, NULL,
     N'seed-alvo-inativo-coluna', N'curador@teste'),
    (@ObjInativo, NULL, NULL, NULL, NULL, NULL, NULL,
     N'seed-alvo-inativo-objeto', N'curador@teste');

-- Dois candidatos vigentes para a mesma coluna sao permitidos pelo modelo. A
-- API deve preserva-los como sinais da mesma coluna, sem duplicar a coluna.
INSERT INTO clsf.CandidatoPii
    (ColunaId, PadraoDetectado, CategoriaLgpd, Confianca,
     ExecucaoDeteccaoId, StatusRevisao)
VALUES
    (@OutraCol, N'outro_objeto', 'PESSOAL', 61.0, @ExecId, 'PENDENTE'),
    (@Col1, N'zz_documento', 'PESSOAL', 82.5, @ExecId, 'CONFIRMADO'),
    (@Col1, N'cpf', 'PESSOAL', 95.0, @ExecId, 'PENDENTE'),
    (@Col1, N'falso_positivo', 'PESSOAL', 12.0, @ExecId, 'REJEITADO');

-- Matriz de acesso em ordem fisica deliberadamente diferente do contrato da
-- API. Os empates exercitam todos os termos do ORDER BY, e os cinco estados
-- documentam a nulabilidade real trazida pelo SQL Server. A permissao do outro
-- objeto seria um falso positivo da antiga heuristica por prefixo textual.
INSERT INTO seg.Permissao
    (BancoDadosId, NomeConcedido, NomeConcedente, NomePermissao,
     EstadoPermissao, DescricaoClasse, ObjetoId, NomeSecuravel,
     UltimaExecucaoId, EstaPresente)
VALUES
    (@BancoId, N'z_operador', N'dbo', N'SELECT', N'GRANT',
     N'OBJECT_OR_COLUMN', @ObjId, N'OBJECT::dbo.FonteDados', @ExecId, 1),
    (@BancoId, N'a%_[principal]', NULL, N'UPDATE', NULL,
     N'OBJECT_OR_COLUMN', @ObjId, N'OBJECT::dbo.FonteDados', @ExecId, 1),
    (@BancoId, N'a%_[principal]', N'security_admin', N'SELECT', N'DENY',
     N'OBJECT_OR_COLUMN', @ObjId, N'OBJECT::dbo.FonteDados.cpf_cliente', @ExecId, 1),
    (@BancoId, N'a%_[principal]', N'dbo', N'SELECT', N'GRANT_WITH_GRANT_OPTION',
     N'OBJECT_OR_COLUMN', @ObjId, N'OBJECT::dbo.FonteDados', @ExecId, 1),
    (@BancoId, N'a%_[principal]', N'dbo', N'SELECT', N'REVOKE',
     N'OBJECT_OR_COLUMN', @ObjId, N'OBJECT::dbo.FonteDados.email_contato', @ExecId, 1),
    (@BancoId, N'outro_objeto', N'dbo', N'SELECT', N'GRANT',
     N'OBJECT_OR_COLUMN', @OutroObjId,
     N'OBJECT::dbo.FonteDados.coluna_outro', @ExecId, 1),
    (@BancoId, N'inativo', N'dbo', N'DELETE', N'DENY',
     N'OBJECT_OR_COLUMN', @ObjId, N'OBJECT::dbo.FonteDados', @ExecId, 0);

-- Cadeia deterministica para os contratos de linhagem da API:
-- OrigemDados -> FonteDados.coluna_outro -> FonteDados -> RelatorioDados
-- (as setas acima representam o fluxo do dado; a tabela persiste o sentido
-- referenciador -> referenciado). As tres arestas locais omitem servidor,
-- conforme o namespace observado pelo SQL Server (ADR-0034): ate o hostname
-- da propria origem, quando explicito, representa referencia externa textual.
-- Duas referencias externas homonimas em esquemas distintos provam que a
-- identidade nao pode usar apenas banco+nome.
INSERT INTO linh.DependenciaObjeto
    (ObjetoReferenciadorId, ObjetoReferenciadoId, ServidorReferenciado,
     BancoReferenciado, EsquemaReferenciado, EntidadeReferenciada,
     ColunaReferenciada, EhCrossDatabase, EhCrossServer, EhAmbigua,
     EstaResolvida, ClasseDependencia, HashLinha,
     PrimeiraExecucaoId, UltimaExecucaoId)
VALUES
    (@ObjId, @OutroObjId, NULL, N'SuiteBanco', N'dbo',
     N'FonteDados.coluna_outro', NULL, 0, 0, 0, 1, 'OBJETO_SQL',
     HASHBYTES('SHA2_256', N'seed-linhagem-upstream-1'), @ExecId, @ExecId),
    (@OutroObjId, @OrigemObjId, NULL, N'SuiteBanco', N'dbo',
     N'OrigemDados', NULL, 0, 0, 0, 1, 'OBJETO_SQL',
     HASHBYTES('SHA2_256', N'seed-linhagem-upstream-2'), @ExecId, @ExecId),
    (@ConsumidorObjId, @ObjId, NULL, N'SuiteBanco', N'dbo',
     N'FonteDados', NULL, 0, 0, 0, 1, 'OBJETO_SQL',
     HASHBYTES('SHA2_256', N'seed-linhagem-downstream-1'), @ExecId, @ExecId),
    (@ObjId, NULL, N'externo-host', N'ExternoDb', N'financeiro',
     N'CadastroRemoto', NULL, 1, 1, 0, 0, 'ETL_EXTERNO',
     HASHBYTES('SHA2_256', N'seed-linhagem-externa-a'), @ExecId, @ExecId),
    (@ObjId, NULL, N'externo-host', N'ExternoDb', N'comercial',
     N'CadastroRemoto', NULL, 1, 1, 1, 0, 'ETL_EXTERNO',
     HASHBYTES('SHA2_256', N'seed-linhagem-externa-b'), @ExecId, @ExecId),
    (@ObjId, @ObjInativo, N'suite-host,1433', N'SuiteBanco', N'arquivado',
     N'ObjetoInativo', NULL, 0, 0, 0, 1, 'OBJETO_SQL',
     HASHBYTES('SHA2_256', N'seed-linhagem-alvo-inativo'), @ExecId, @ExecId),
    (@ObjId, @ObjAncestralInativo, N'suite-host,1433', N'SuiteBanco', N'zz_inativo',
     N'ObjetoSobEsquemaInativo', NULL, 0, 0, 0, 1, 'OBJETO_SQL',
     HASHBYTES('SHA2_256', N'seed-linhagem-ancestral-inativo'), @ExecId, @ExecId),
    -- NULL, vazio e "?" sao estados distintos; uma sentinela textual nao pode
    -- fundir dois nos externos que o SQL Server permite identificar assim.
    (@ObjId, NULL, N'sentinela-host', N'SentinelaDb', NULL,
     N'IdentificadorSentinela', NULL, 1, 1, 0, 0, 'ETL_EXTERNO',
     HASHBYTES('SHA2_256', N'seed-linhagem-sentinela-null'), @ExecId, @ExecId),
    (@ObjId, NULL, N'sentinela-host', N'SentinelaDb', N'?',
     N'IdentificadorSentinela', NULL, 1, 1, 0, 0, 'ETL_EXTERNO',
     HASHBYTES('SHA2_256', N'seed-linhagem-sentinela-interrogacao'), @ExecId, @ExecId);

DECLARE @FanoutN INT = 1;
WHILE @FanoutN <= 510
BEGIN
    DECLARE @Sufixo VARCHAR(3) = RIGHT('000' + CONVERT(VARCHAR(3), @FanoutN), 3);
    INSERT INTO linh.DependenciaObjeto
        (ObjetoReferenciadorId, ObjetoReferenciadoId, ServidorReferenciado,
         BancoReferenciado, EsquemaReferenciado, EntidadeReferenciada,
         ColunaReferenciada, EhCrossDatabase, EhCrossServer, EhAmbigua,
         EstaResolvida, ClasseDependencia, HashLinha,
         PrimeiraExecucaoId, UltimaExecucaoId)
    VALUES
        (@FanoutObjId, NULL, N'fanout-host', N'FanoutDb', N'esquema_' + @Sufixo,
         N'Origem_' + @Sufixo, NULL, 1, 1, 0, 0, 'ETL_EXTERNO',
         HASHBYTES('SHA2_256', N'seed-linhagem-fanout-' + @Sufixo), @ExecId, @ExecId);
    SET @FanoutN += 1;
END;

EXEC ctrl.sp_EncerrarExecucao @ExecucaoId = @ExecId, @Status = 'CONCLUIDO', @LinhasColetadas = 540;

-- Segunda coleta real para materializar versoes temporais. Os estados finais
-- voltam aos valores que os demais testes esperam; a historia, porem, conserva
-- alteracoes de objeto, coluna, remocao e curadoria para o contrato da timeline.
EXEC ctrl.sp_IniciarExecucao @FonteId = @FonteId, @Dominio = 'CATALOGO',
                             @NomeColetor = N'seed-suite-historico',
                             @ExecucaoId = @ExecHistId OUTPUT;

-- Simula uma primeira versao sobrevivente depois da retencao: a identidade
-- nasceu na coleta inicial, mas o predecessor ja nao esta disponivel. Nao e
-- uma criacao nem entra na contagem agregada da primeira carga.
INSERT INTO cat.Coluna
    (ObjetoId, NomeColuna, PosicaoOrdinal, TipoDado, HashLinha,
     PrimeiraExecucaoId, UltimaExecucaoId, EstaPresente)
VALUES
    (@ObjId, N'coluna_predecessor_expurgado', 101, N'int',
     HASHBYTES('SHA2_256', N'seed-coluna-predecessor-expurgado'),
     @ExecId, @ExecHistId, 0);

UPDATE cat.Objeto
SET Descricao = N'Versao intermediaria para teste de historico',
    HashModulo = HASHBYTES('SHA2_256', N'seed-modulo-v2'),
    HashLinha = HASHBYTES('SHA2_256', N'seed-objeto-v2'),
    UltimaExecucaoId = @ExecHistId
WHERE ObjetoId = @ObjId;

-- Separar versoes inclusive com resolucao efetiva de relogio maior que 10 ms.
WAITFOR DELAY '00:00:00.050';

UPDATE cat.Objeto
SET Descricao = N'Ativo com marcador-descritivo-exclusivo',
    HashModulo = NULL,
    HashLinha = HASHBYTES('SHA2_256', N'seed-objeto'),
    UltimaExecucaoId = @ExecHistId
WHERE ObjetoId = @ObjId;

WAITFOR DELAY '00:00:00.050';

-- A collation padrao do banco e case-insensitive, mas o historico precisa
-- preservar uma alteracao textual que muda somente caixa.
UPDATE cat.Objeto
SET Descricao = N'Ativo com marcador-descritivo-EXCLUSIVO',
    HashLinha = HASHBYTES('SHA2_256', N'seed-objeto-case'),
    UltimaExecucaoId = @ExecHistId
WHERE ObjetoId = @ObjId;

WAITFOR DELAY '00:00:00.050';

UPDATE cat.Objeto
SET Descricao = N'Ativo com marcador-descritivo-exclusivo',
    HashLinha = HASHBYTES('SHA2_256', N'seed-objeto'),
    UltimaExecucaoId = @ExecHistId
WHERE ObjetoId = @ObjId;

UPDATE cat.Coluna
SET TamanhoMaximo = 800,
    HashLinha = HASHBYTES('SHA2_256', N'seed-col2-v2'),
    UltimaExecucaoId = @ExecHistId
WHERE ColunaId = @Col2;

WAITFOR DELAY '00:00:00.050';

UPDATE cat.Coluna
SET TamanhoMaximo = 400,
    HashLinha = HASHBYTES('SHA2_256', N'seed-col2'),
    UltimaExecucaoId = @ExecHistId
WHERE ColunaId = @Col2;

INSERT INTO cat.Coluna
    (ObjetoId, NomeColuna, PosicaoOrdinal, TipoDado, Escala, PermiteNulo,
     HashLinha, PrimeiraExecucaoId, UltimaExecucaoId)
VALUES
    (@ObjId, N'coluna_adicionada_depois', 100, N'datetime2', 7, 1,
     HASHBYTES('SHA2_256', N'seed-coluna-nova'), @ExecHistId, @ExecHistId);
SET @ColNova = SCOPE_IDENTITY();

WAITFOR DELAY '00:00:00.050';

UPDATE cat.Coluna
SET EstaPresente = 0,
    HashLinha = HASHBYTES('SHA2_256', N'seed-coluna-nova-inativa'),
    UltimaExecucaoId = @ExecHistId
WHERE ColunaId = @ColNova;

UPDATE cat.Coluna
SET EstaPresente = 0,
    HashLinha = HASHBYTES('SHA2_256', N'seed-coluna-inativa-final'),
    UltimaExecucaoId = @ExecHistId
WHERE ColunaId = @ColInativa;

UPDATE cat.Objeto
SET EstaPresente = 0,
    HashLinha = HASHBYTES('SHA2_256', N'seed-objeto-inativo-final'),
    UltimaExecucaoId = @ExecHistId
WHERE ObjetoId = @ObjInativo;

UPDATE clsf.MarcacaoCatalogo
SET BaseLegal = N'Consentimento', AtualizadoPor = N'revisor@teste',
    AtualizadoEm = SYSUTCDATETIME()
WHERE ObjetoId = @ObjId;

WAITFOR DELAY '00:00:00.050';

UPDATE clsf.MarcacaoCatalogo
SET BaseLegal = N'Execucao de contrato', AtualizadoPor = N'curador@teste',
    AtualizadoEm = SYSUTCDATETIME()
WHERE ObjetoId = @ObjId;

-- Um legado podia limpar uma marcacao ja preenchida. O contrato v2 precisa
-- manter essa versao vazia como REMOCAO e a volta do conteudo como RESTAURACAO.
UPDATE clsf.MarcacaoCatalogo
SET DominioDado = NULL, CategoriaLgpd = NULL, BaseLegal = NULL,
    ResponsavelDado = NULL, PoliticaRetencao = NULL, Observacoes = NULL,
    AtualizadoPor = N'removedor@teste', AtualizadoEm = SYSUTCDATETIME()
WHERE ColunaId = @ColInativa;

WAITFOR DELAY '00:00:00.050';

UPDATE clsf.MarcacaoCatalogo
SET Observacoes = N'seed-alvo-inativo-coluna',
    AtualizadoPor = N'curador@teste', AtualizadoEm = SYSUTCDATETIME()
WHERE ColunaId = @ColInativa;

-- Estados intermediarios dentro da mesma transacao tem periodo temporal vazio
-- e nao podem vazar como eventos. O estado observavel depois do COMMIT e igual
-- ao anterior, logo a timeline deste ativo continua apenas com sua criacao.
BEGIN TRANSACTION;
UPDATE cat.Objeto
SET Descricao = N'intermediario-zero-1',
    HashLinha = HASHBYTES('SHA2_256', N'seed-outro-zero-1'),
    UltimaExecucaoId = @ExecHistId
WHERE ObjetoId = @OutroObjId;
UPDATE cat.Objeto
SET Descricao = N'intermediario-zero-2',
    HashLinha = HASHBYTES('SHA2_256', N'seed-outro-zero-2'),
    UltimaExecucaoId = @ExecHistId
WHERE ObjetoId = @OutroObjId;
UPDATE cat.Objeto
SET Descricao = N'Ativo adversarial de outra identidade',
    HashLinha = HASHBYTES('SHA2_256', N'seed-outro-objeto'),
    UltimaExecucaoId = @ExecHistId
WHERE ObjetoId = @OutroObjId;
COMMIT TRANSACTION;

EXEC ctrl.sp_EncerrarExecucao @ExecucaoId = @ExecHistId,
                              @Status = 'CONCLUIDO', @LinhasColetadas = 8;

-- Ponteiros de publicacao sao a versao observada do catalogo; UltimaExecucaoId
-- em cat.* representa ultima mudanca e deliberadamente nao e usado como versao.
INSERT INTO ctrl.CatalogoPublicado
    (FonteId, VersaoCatalogo, CatalogoExecucaoId, CicloId,
     StatusPublicacao, PublicadoEm)
VALUES
    (@FonteId, 2, @ExecHistId, NULL, 'CONCLUIDO', SYSUTCDATETIME());

INSERT INTO ctrl.CatalogoBancoPublicado
    (FonteId, NomeBanco, VersaoCatalogo, CatalogoExecucaoId, CicloId, PublicadoEm)
VALUES
    (@FonteId, N'SuiteBanco', 2, @ExecHistId, NULL, SYSUTCDATETIME());
GO
